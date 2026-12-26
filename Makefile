CFLAGS = -I. -Os -g
# the sibling repositories, each cloned beside this one; an object of
# theirs not yet built is made from its source by make's built-in rule
ABAP = ../asynchronousByzantineAgreementProtocols
RSEC = ../ReedSolomonErasureCoding
SSS = ../ShamirSecretSharing
MLS = ../MerkleLamportSignature
HUF = ../canonicalHuffman
RMD128 = ../rmd128
RMD160 = ../rmd160
SHA256 = ../sha256
SHA3 = ../sha3
# the library binds the agreement and the primitives its recipes call
LIBINC = -I$(ABAP) -I$(RSEC) -I$(SSS) -I$(MLS) -I$(HUF)
SEATLIB = halfsiphash.o $(ABAP)/bkr94acs.o $(ABAP)/bracha87Fig1.o $(RSEC)/rsec.o $(RSEC)/rsecMk.o $(SSS)/sss.o $(SSS)/sssMk.o $(MLS)/mls.o $(HUF)/huf.o
SEATOBJ = rsecFrm.o $(SEATLIB)
TESTSEAT = rsecFrmT.o $(SEATLIB)
# a caller deals it the hash suites: the examples two, the harness and acSize five
EXINC = -I$(RMD128) -I$(SHA256)
EXOBJ = $(RMD128)/rmd128.o $(SHA256)/sha256.o
TESTINC = $(EXINC) -I$(RMD160) -I$(SHA3)
TESTOBJ = $(EXOBJ) $(RMD160)/rmd160.o $(SHA3)/sha3256.o $(SHA3)/sha3512.o

all: ac.o acUDP acTCP acDealer acSeat acSize

clean:
	rm -f ac.o acfake.o fakeTest.out fakeTestAc.out acMem.o acTest.o rsecFrm.o rsecFrmT.o halfsiphash.o sz.*

clobber: clean
	rm -f acUDP acTCP acDealer acSeat acSize acTest rsecFrmTest fakeTest fakeTestAc testDealer testSeat

# the library: one seat
ac.o: ac.c ac.h acTest.h rsecFrm.h halfsiphash.h $(ABAP)/bracha87Fig1.h $(ABAP)/bkr94acs.h
	$(CC) $(CFLAGS) $(LIBINC) -c ac.c

# the examples: an operator launching N seats as processes, over UDP and over TCP
acUDP: example/acUDP.c ac.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acUDP example/acUDP.c ac.o $(SEATOBJ) $(EXOBJ) -lpthread

acTCP: example/acTCP.c ac.h halfsiphash.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acTCP example/acTCP.c ac.o $(SEATOBJ) $(EXOBJ)

# a dealer that prints a key per seat and deals the seats that dial it, and its seat, a chat over UDP or TCP
acDealer: example/dealer.c ac.h halfsiphash.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acDealer example/dealer.c ac.o $(SEATOBJ) $(EXOBJ)

acSeat: example/seat.c ac.h halfsiphash.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acSeat example/seat.c ac.o $(SEATOBJ) $(EXOBJ)

# one seat sized on one machine: the pieces of its work timed, with the library's
# own functions, and its memory counted on acSize's own copy of the library, whose
# allocator calls are acSize's
SIZEMEM = -Dmalloc=sizeMalloc -Dcalloc=sizeCalloc -Drealloc=sizeRealloc -Dfree=sizeFree
acMem.o: ac.c ac.h acTest.h rsecFrm.h halfsiphash.h $(ABAP)/bracha87Fig1.h $(ABAP)/bkr94acs.h
	$(CC) $(CFLAGS) $(LIBINC) $(SIZEMEM) -c -o acMem.o ac.c

acSize: acSize.c ac.h rsecFrm.h halfsiphash.h acMem.o $(SEATOBJ) $(TESTOBJ)
	$(CC) $(CFLAGS) $(LIBINC) $(TESTINC) -o acSize acSize.c acMem.o $(SEATOBJ) $(TESTOBJ)

rsecFrm.o: rsecFrm.c rsecFrm.h $(RSEC)/rsec.h
	$(CC) $(CFLAGS) -I$(RSEC) -c rsecFrm.c

halfsiphash.o: halfsiphash.c halfsiphash.h
	$(CC) $(CFLAGS) -c halfsiphash.c

# the framer and the library with their test hooks, and the tests bound to
# them; the TESTASSERTs are assert(3), so with -DNDEBUG they check nothing
rsecFrmT.o: rsecFrm.c rsecFrm.h $(RSEC)/rsec.h
	$(CC) $(CFLAGS) -I$(RSEC) -DAC_TEST -c -o rsecFrmT.o rsecFrm.c

rsecFrmTest: test/rsecFrmTest.c rsecFrm.h rsecFrmT.o halfsiphash.h halfsiphash.o $(RSEC)/rsec.h $(RSEC)/rsec.o
	$(CC) $(CFLAGS) -I$(RSEC) -o rsecFrmTest test/rsecFrmTest.c rsecFrmT.o halfsiphash.o $(RSEC)/rsec.o

acTest.o: ac.c ac.h acTest.h rsecFrm.h halfsiphash.h $(ABAP)/bracha87Fig1.h $(ABAP)/bkr94acs.h
	$(CC) $(CFLAGS) $(LIBINC) -DAC_TEST -c -o acTest.o ac.c

acTest: test/ac.c ac.h acTest.h acTest.o $(TESTSEAT) $(TESTOBJ)
	$(CC) $(CFLAGS) $(LIBINC) $(TESTINC) -DAC_TEST -o acTest test/ac.c acTest.o $(TESTSEAT) $(TESTOBJ) -lpthread

# n seats faked in one process, for an application's own tests: it links this in place of ac.o and what ac.o binds
acfake.o: acfake.c acfake.h ac.h
	$(CC) $(CFLAGS) -c acfake.c

# one caller of ac.h linked both ways, with the fake and with the library
fakeTest: test/acfake.c ac.h acfake.h acfake.o $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -DACFAKE -o fakeTest test/acfake.c acfake.o $(EXOBJ) -lpthread

fakeTestAc: test/acfake.c ac.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o fakeTestAc test/acfake.c ac.o $(SEATOBJ) $(EXOBJ)

# across hosts: the dealer sizes each host with acSize, deals the seats through each host's command and gathers
# their reports; each seat runs where it is built, so neither is in check; a seat's reader is a thread of its own
testDealer: test/dealer.c ac.h
	$(CC) $(CFLAGS) -o testDealer test/dealer.c

testSeat: test/seat.c ac.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o testSeat test/seat.c ac.o $(SEATOBJ) $(EXOBJ) -lpthread

# The deployments the arms declare, one a membership, datagram and loss: acSize sizes this machine, given no -W, so
# it finds what a seat on this host keeps and declares that (or the least uplink it takes where none is
# given, 100 Mbit/s, where the seat keeps more), and every field of its declare: line acTest takes is what each arm
# of that membership declares: -W, -L, -S, -D, the datagram (-d, acTest's -F), the abandon (-A), the ingress table
# (-I, acTest's -m) and the signings (-s), an arm's own option after them standing in place of the sizing's.  Not
# -R: a sizing's retention is one record, the least the seats accept, and how long a seat can be away is what a
# retention buys, so the arms keep the harness's or set their own (-M).
# These sizings take acSize's default suites, rmd128 to sign and sha256 to commit and for the kdf, the harness's too,
# at 256 signings a key (-s 8), so an arm that sets -H, -k or -s runs at what those measured, and one sizing is
# given -B, the burst arm's.  A sizing that prints no declare: line is no file, its
# output shown, and the arms do not run.
# acSize reckons every message the longest, incompressible, where the arms run 1 to 30
# positions of 200-byte blobs or their own -u: the derived tick and the legs' are sized for the longest message
# whatever a run sends, so what this host carries at that message is the declaration every arm of the membership
# runs at
SIZES_CHECK = sz.4.1 sz.4.1.d508.D10 sz.4.1.d508.D5 sz.6.1 sz.7.2 sz.13.4
SIZES_ABANDON = sz.3.0 sz.4.1 sz.4.1.d4096 sz.6.1 sz.7.1
SIZED = sed -n 's/^declare: -W \([0-9]*\) -L \([0-9]*\) -S \([0-9/]*\) -D \([0-9]*\) -d \([0-9]*\) -R [0-9]* -A \([0-9]*\) -I \([0-9]*\)\( -B [0-9]*\)\{0,1\} -s \([0-9]*\) [0-9]* [0-9]*$$/-W \1 -L \2 -S \3 -D \4 -F \5 -A \6 -m \7 -s \9/p'

# the arm declares what acSize measured this host can carry
sz.3.0: acSize
	./acSize 3 0 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.4.1: acSize
	./acSize 4 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.4.1.d508.D10: acSize
	./acSize -d 508 -D 10 4 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.4.1.d508.D5: acSize
	./acSize -d 508 -D 5 -B 400 4 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.4.1.d4096: acSize
	./acSize -d 4096 4 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.6.1: acSize
	./acSize 6 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.7.1: acSize
	./acSize 7 1 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.7.2: acSize
	./acSize 7 2 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

sz.13.4: acSize
	./acSize 13 4 > $@.out; $(SIZED) $@.out > $@.t && test -s $@.t && mv $@.t $@ || { cat $@.out; exit 1; }

# one recipe at a time, even under -j: a sizing measures this host's CPU, so a build or another sizing beside it
# would inflate the -S every arm runs at.  With no sources, GNU make and BSD make alike apply it to the whole run
.NOTPARALLEL:

# the fake shows a caller what the library does: the same scenes, the same lines.  In seconds, and on its own too
check_fake: fakeTest fakeTestAc
	./fakeTest > fakeTest.out || { cat fakeTest.out; exit 1; }
	./fakeTestAc > fakeTestAc.out || { cat fakeTestAc.out; exit 1; }
	cmp fakeTest.out fakeTestAc.out

# An arm that sets -A 22 (or another abandon of its own) sets it below its cut or hold, which by its scene outlasts
# the abandon, and at or past the least the seats take at t > 0, the longest one agreement with a member gone runs
# (33 ticks at the most at the sizing's patience of 2, where the base tick is just under the tick; a sizing's base
# tick, a round's small rows, is a fraction of its tick, and the least then a few ticks):
# so the machines the held seat would have met stop at that count while it is held
#
# An arm run at -V is one whose side the order of arrivals decides, which no declaration fixes on a real host: alone,
# or held there by its scene and judged on that side's count (-O n).
# It runs every seat on the harness's one-thread executor, with no sizing: one clock that moves only to the next
# event, no processor time charged, each datagram's arrival its wire time at -W 2500000 and up to 20 ms more drawn
# from seed 1 (another for four arms, each saying why), at 508 bytes, the datagram a host whose long is 32 bits takes too:
# the same run on every host, and the arm judged on its side's own count.  Every seed from 1 to 8 takes each arm's
# side there, but for those four
check: check_fake rsecFrmTest acTest acSize $(SIZES_CHECK)
# the datagram framer's own test
	./rsecFrmTest
# four seats, t = 1: every seat's rotation, then the end
	./acTest `cat sz.4.1` 4 1
# every other kdf suite the harness takes, its keyed HMAC on every message
	./acTest `cat sz.4.1` -k rmd128 4 1
	./acTest `cat sz.4.1` -k rmd160 4 1
	./acTest `cat sz.4.1` -k sha3256 4 1
	./acTest `cat sz.4.1` -k sha3512 4 1
# every other commit suite, each the width of the value, the message hash, both trees and the link
	./acTest `cat sz.4.1` -H rmd128:rmd128 4 1
	./acTest `cat sz.4.1` -H rmd128:sha3256 4 1
	./acTest `cat sz.4.1` -H rmd128:sha3512 4 1
# ten positions and the end: seven messages a seat, the rotations a context of four signings (-s 2) is due between
# them
	./acTest `cat sz.4.1` -s 2 -n 10 4 1
# the smallest signing context: a rotation every other slot, switching contexts
	./acTest `cat sz.4.1` -n 6 -s 1 4 1
# the laggard: its proposals held back past patience, presented again or let go
	./acTest `cat sz.4.1` -z 22 -n 10 4 1
# the laggard across switches of signing context
	./acTest `cat sz.4.1` -z 22 -s 1 -n 12 4 1
# a value's INITIAL and unit lost once to every other seat at every position: said again at the first sweep a tick
# past the send, inside step 2's patience, so no seat enters 0 for the honest seat it only delayed; at 4 1, at 7 2,
# and under a declared loss at a short datagram, where the unit is many trains
	./acTest `cat sz.4.1` -z l -n 4 4 1
	./acTest `cat sz.7.2` -z l -n 3 7 2
	./acTest `cat sz.4.1.d508.D10` -z l -n 3 4 1
# and a unit of a long message, many trains, lost so: the judge also asks that a seat took the value late
	./acTest `cat sz.4.1` -u 285930r -z l -n 4 4 1
# on the executor at a sizing's figures with nothing lost: a sweep comes no sooner than what would retire what it
# repeats could have come back, so it finds nothing to send, at a long message and at 7 2
	./acTest -V 1 `cat sz.4.1` -u 285930r -n 4 4 1
	./acTest -V 1 `cat sz.7.2` -n 3 7 2
# a seat that proposes nothing, its positions launched on the others' rows
	./acTest `cat sz.4.1` -i -n 6 4 1
# the same, the others' agreement rows of position 2 held from seat 3 and seat 3's rows of it from the others until seat 0's position 5 leaves: no recover leg of 2 reaches seat 3, so its launch of 3, with nothing new held ahead since its last launch, looks up the rows held ahead and finds them under its own name
	./acTest `cat sz.4.1` -i -n 4 -O E:-:3:a:-:-:-:2:l@0/5 -O E:3:0:-:-:-:-:2:l@0/5 -O E:3:1:-:-:-:-:2:l@0/5 -O E:3:2:-:-:-:-:2:l@0/5 4 1
# a seat cut off and carried back by the live machines' re-sends, the cut ending inside the others' live windows (:l):
# the abandon twice the longest agreement, seat N-1's of position 1, which cannot end before the cut's 40 ticks
	./acTest `cat sz.4.1` -x 40:l -n 2 -A 82 4 1
# a seat with nothing to say, moved only by the others' rows under names it has not minted: cut inside the pause,
# and held past the others' live windows (-7)
	./acTest `cat sz.4.1` -i -n 8 -Z 0:8 -y 4 -x 60 -7 4 1
# the same seat back while the chain idles again (-Z given again), every window of the others closed: the newest
# record's description, said to it, is all that moves it, and it is at the head, and no further, before any seat
# proposes; on the executor, so the idle is held in ticks on every host.  The pause is short of an abandon a position,
# so it walks there a DISCOVER's fold at a time, not a saying at a time
	./acTest -V 1:20000 -W 2500000 -F 508 -s 8 -i -n 12 -Z 0:8 -Z f6:120 -y 4 -x 130 -7 -O n:b 4 1
# and the network playing back to it, once each, T seats' descriptions of a position let go (-O J): one position past
# the head is launched on them, and its fold, seat N-1's own agreement's, is no reason for another
	./acTest -V 1:20000 -W 2500000 -F 508 -s 8 -i -n 12 -Z 0:8 -Z f5:200 -y 4 -x 130 -7 -O J -O n:b 4 1
# and beside a Byzantine seat whose descriptions to it are under a name nobody mints, held there for the chain's life:
# one seat's word, held already, is no reason for a fold to launch past the head
	./acTest -V 1:20000 -W 2500000 -F 508 -s 8 -i -n 10 -Z 0:8 -Z f5:300 -y 4 -x 200 -7 -b 4194304 -2 7 2
# and one that hears the word while it lacks a member at position 2, its ingress healed before its egress (-X), then
# folds position 3 on its own agreement, the others' descriptions there held till it has (-O E): the word it holds was
# spent on that launch, so the next saying moves it.  Its side is the order of arrivals', pinned by the seed
	./acTest -V 3:20000 -W 2500000 -F 508 -s 8 -i -n 12 -Z 0:8 -Z f6:300 -y 14 -x 126 -X 150 -O E:-:3:d:b:-:0:2:l@0/6 -O E:-:3:l:b:-:0:2:l@0/6 -O E:-:3:r:b:n:-:3:f@3/3 -O n:d 4 1
# and each saying past the first under a proof that fails (-O Y), as anyone who overheard it can say it: no reason to
# launch, so seat 3 is where it was when the pause ends; the same scene, so the same seed
	./acTest -V 3:20000 -W 2500000 -F 508 -s 8 -i -n 12 -Z 0:8 -Z f6:300 -y 14 -x 126 -X 150 -O E:-:3:d:b:-:0:2:l@0/6 -O E:-:3:l:b:-:0:2:l@0/6 -O E:-:3:r:b:n:-:3:f@3/3 -O Y 4 1
# an idle chain whose seats are all at its head: nothing is said
	./acTest -V 1:20000 -W 2500000 -F 508 -s 8 -i -n 12 -Z 0:8 -Z f6:200 4 1
# the seat with nothing to say back past the others' last launch, inside the abandon their last record is held for
# and late in it, less than another abandon of ticks left: the last link's description is said at every tick there
	./acTest -V 1:20000 -W 2500000 -F 508 -i -n 8 -Z 0:8 -y 4 -x 132 -7 -O n:b 4 1
# a Byzantine seat silent but for rows naming each record the others hold, oldest first: each starts recover legs, and
# those of a record behind the last it named say their units no more
	./acTest -V 1:20000 -W 2500000 -F 508 -b 2097152 -n 16 -O n:f 4 1
# a seat back from a cut folds what it missed, and neither its exchange legs' units there nor the values the subsets left
# out are said again to a seat whose rows name a later position: each would share its uplink with its newest value
	./acTest -V 1:20000 -W 2500000 -F 508 -x 90 -7 -n 12 -A 22 -O n:uv 4 1
# an exchange leg's unit is said a first time to a seat past the position all the same, and a value its subset holds again:
# seat 3's, which hears nothing but its own broadcasts' rows at first
	./acTest -V 1:20000 -W 2500000 -F 508 -3 60 -n 14 -A 22 -O n:co 4 1
# a framer held full nine in ten of its loop's turns on a long path: a leg's sweep that a pass held up ran late, and the
# next counts from then, not from its pass's start; with the leg's own mark gone, seven of seeds 1 to 8 sweep one early
	./acTest -V 1:20000 -W 100000000 -L 250 -D 10 -F 508 -u 2000 -n 10 -O F:0:2000:1800 4 1
# a retention small enough to wrap under loss, at the sizing's 508-byte datagram so its parts span shards enough to
# carry parity.  Here and in every ring arm the retention is records of the longest the sizing derives (-M k/dr),
# chosen for how many of the arm's own blobs' records it holds: here 5/4, ten of these (72706 bytes at d508.D10,
# beside the rotation's 17890) and not eleven while the rotation's is held, so the thirty positions wrap it twice
# over; that sizing's longest record moves with its -W and -S (the parity), and that holds from 596 to 654 KB of it
	./acTest `cat sz.4.1.d508.D10` -u 30000 -n 30 -M 5/4r 4 1
# loss in bursts, at the sizing's 508-byte datagram so a burst leaves trains part arrived; sized with the burst
# declared, -B 400 the longest of the mean 200 made here, since the seats wait a declared burst out and the abandon
# must cover that wait.  Thirty positions: bursts come seconds apart, and some chains of ten end with none drawn
	./acTest `cat sz.4.1.d508.D5` -B 200 -n 30 4 1
# a socket that pushes back every seventh send: the datagram stays due, the same one sent next
	./acTest `cat sz.4.1` -9 7 4 1
# every datagram held up to 20 ms, a train's fragments reordered: the framer asks once a train and a train refused is
# refused whole, so nothing is left in reassembly and the lossless run reconciles message for message; the delay
# declared as the path's, so the tick, the base tick and the exchange tick each add 5 of its crossings
	./acTest `cat sz.4.1` -L 20 -n 4 4 1
# every seat's ingress table four entries: the others' churn evicts a unit's train in flight, the framer notifies its
# loss, and the seat counts it, charged to its sender, in the lossless reconciliation
	./acTest `cat sz.4.1` -L 0:4 4 1
# and a Byzantine seat's echoes padded to two shards, every fourth: a row's train lost there as a unit's is, notified.
# Nine entries: a seat left out of a subset at 4 1 is owed at once the (N - 1)(N - 2) = 6 exchange sign parts of four
# fragments and the N - 1 = 3 members' own units, and a table under that completes none
	./acTest `cat sz.4.1` -b 131072 -L 0:9 -n 4 4 1
# the whole network dark from the go
	./acTest `cat sz.4.1` -Y -x 12 4 1
# the whole network dark once seat N-1's INITIAL of position 2 is out, that position in flight at every seat (-y p2)
	./acTest `cat sz.4.1` -Y -y p2 -x 12 -n 10 4 1
# the whole network dark past the abandon: agreements outlast their count
	./acTest `cat sz.4.1` -Y -y 0 -x 100 -A 22 -n 3 4 1
# one seat dark past the abandon while the others go on
	./acTest `cat sz.4.1` -y 0 -x 100 -7 -A 22 -n 6 4 1
# a dealer that sends one seat nothing of its own, the exchange toward that seat dark, the cut ending inside the
# others' live windows (:l), the legs' abandon twice the cut's 40 ticks and a tick, a leg's sweep a tick at least
	./acTest `cat sz.4.1` -C 1 -U 40:l -n 2 -A 82 4 1
# the same past the abandon: that seat alone lets the position go unfolded, and the others' rows played back to it
# there are counted stopped, at it alone; the recover legs toward it there held until the position leaves seat 0's live
# window, since they start at the others' let-go of their agreement and would carry it in the tick it lets its own go
	./acTest `cat sz.4.1` -C 1 -U 40 -n 2 -A 22 -I 2:s -O E:-:3:r:-:-:-:1:l@0/1 4 1
# the same dealer, member 1's data parts to seat N-1 held at position 2 until it leaves: the record's copy at the
# kept assembly meets seat 0, a member whose own unit it never held
	./acTest `cat sz.4.1` -C 1 -n 3 -A 22 -O E:-:3:-:b:d:1:2:l:c 4 1
# and seat 2 sends seat N-1 no part of seat 0's unit: below T there, the member kept and the record without it, seat
# 0's recover leg of its own value bringing the unit to the record's copy, its sign part ahead of its shard
	./acTest `cat sz.4.1` -C 2 -n 3 -u 60000 4 1
# one seat's exchange dark past the abandon, until its first position leaves its live window, an abandon of exchange
# sweeps past its subset (-U r, a state): what it was not dealt comes by the others' legs
	./acTest `cat sz.4.1` -U r -n 3 4 1
# a Byzantine row sender saying HOLDING of nothing
	./acTest `cat sz.4.1` -b 1 -n 10 4 1
# the same at 7 2 (-A 22, -n 4): the honest seats ask it again to their count.  A leg's reply owed it still owed
# when that leg stops at its count, which the egress passes over, is order: none on the xeon or lab5, one run each,
# the count shown, not judged
	./acTest `cat sz.7.2` -b 1 -A 22 -n 4 7 2
# a seat's agreement rows under random names: held at the others to the abandon's count of a shape, the rest not
	./acTest `cat sz.4.1` -b 2 -n 10 4 1
# a Byzantine seat's own INITIAL under position 1's name: an initial of another value than the one held, refused
	./acTest `cat sz.4.1` -b 4 -n 4 4 1
# the sign parts it forwards a byte off, in turn anywhere and in the count the signature's structure is read from: refused at the signature and at its structure
	./acTest `cat sz.4.1` -b 8 -n 4 4 1
# and a part carrying the end with its last byte not the end's mark, refused by its shape: met where a returner takes the
# parts from its legs, one of two faulty seats beside a seat cut until the others let go
	./acTest `cat sz.7.2` -b 8 -2 -x 60 -7 -n 4 -A 22 7 2
# the data parts it forwards a byte off: refused at the rsecMk leaf
	./acTest `cat sz.4.1` -b 16 -n 4 4 1
# and every exchange-leg datagram of seats 0 and 1 to it held at position 2 until that position leaves seat 3, so its
# own legs' re-sends keep coming: its data parts land where an honest seat holds one unlike them, by length and by
# bytes
	./acTest -V 1:20000 -W 2500000 -F 508 -b 16 -n 12 -O E:0:3:l:-:-:-:2:l -O E:1:3:l:-:-:-:2:l -O n:xy 4 1
# the parts it forwards a byte short: refused at the length
	./acTest `cat sz.4.1` -b 32 -n 4 4 1
# a noop's or a rotation's sign part it forwards sent as a data part: a shard beside a unit that carries none, refused ahead of its sign part, and a second ahead unlike the first (held past it: the arm below)
	./acTest `cat sz.4.1` -b 8192 -n 4 4 1
# and every exchange-leg datagram of seat 0's to it held at position 1 until that position leaves seat 3, so its own
# legs' re-sends keep coming: such a shard lands where an honest seat holds the rotation's sign part, refused as none
# rides beside it
	./acTest -V 1:20000 -W 2500000 -F 508 -b 8192 -n 6 -O E:0:3:l:-:-:-:1:l -O n:a 4 1
# its own rotation's parts at position 1, every other sign part a data part (-b 1048576), held from seat 0 until that
# position leaves its window: the first late sign part's copy puts seat 3 in seat 0's record as a rotation, and a data
# part after it meets that record, which holds seat 3 with none
	./acTest `cat sz.4.1` -b 1048576 -n 4 -O E:3:0:d:b:-:3:1:l 4 1
# its own value broadcast's data parts, every other one a byte off in turn, and every other one it forwards on its exchange legs a byte short: a re-send meeting the unit held already
	./acTest `cat sz.4.1` -b 262144 -n 4 4 1
# and seat 0's datagrams to it on its value broadcast, and every exchange-leg datagram of seat 0's to it, held at
# position 2 until that position leaves seat 3, so both its broadcast and its legs keep re-sending: a data part of
# each lands where an honest seat holds one of another length; whether a value re-send is the short one turns on
# the alternation over every seat it sends to, so the seed is one where it is
	./acTest -V 5:20000 -W 2500000 -F 508 -b 262144 -n 9 -O E:0:3:d:-:-:3:2:l -O E:0:3:l:-:-:-:2:l -O n:sx 4 1
# its frames under the receiver's own index or a sender past N, refused at the gate before a key is read, and a message the gate passes shorter than its proof
	./acTest `cat sz.4.1` -b 16384 -n 4 4 1
# its description beside its recover legs to a returner, the one seat that asks for one, in turn bits set past N, one past every bit and value, a member's bit off, a member left out with its hash and a byte off: refused at the tag, the bitmap and the count, and at the value and the subset where the returner holds them as one lands
	./acTest `cat sz.7.2` -b 64 -2 -x 60 -7 -n 4 -A 22 7 2
# the same, every honest seat's description to the returner held from seat 0's fold until the returner holds seat 5's rewritten one: its first held description is the Byzantine seat's, so an honest one lands where a held one differs, before the subset
	./acTest `cat sz.7.2` -b 64 -2 -x 60 -7 -n 4 -A 22 -O E:0:6:r:b:n:-:0:f@0/1,d5 -O E:1:6:r:b:n:-:0:f@0/1,d5 -O E:2:6:r:b:n:-:0:f@0/1,d5 -O E:3:6:r:b:n:-:0:f@0/1,d5 -O E:4:6:r:b:n:-:0:f@0/1,d5 7 2
# a unit landing under a seat's word that it was owed nothing: the word lapses, and that unit brings the returner to threshold;
# the unit held back from seat 0 until its record holds seat 1's word (-o w), a state
	./acTest `cat sz.6.1` -u 60000 -n 3 -o w 6 1
# and every allocation of the seat's own, the libraries' through the allocator it gives them, refused once, at its first reach: each taken again, the chain and every message as at the others
	./acTest `cat sz.6.1` -O m -u 60000 -n 3 -o w 6 1
# and each of the search's buffers after its first refused alone, so its own refusal decides
	for k in 3 4 5 6 7 8 9 10 11; do ./acTest `cat sz.6.1` -O m:10:$$k -u 60000 -n 3 -o w 6 1 || exit 1; done
# the seat's making refused at each of its allocations and library calls, one a seat, no seat made and nothing kept;
# then a go refused at each framer, the seat as the call found it, going on the third
	./acTest `cat sz.4.1` -O i 4 1
# the hand-back queue from one entry: its growth, which the judge counts, then the growth refused at seat N-1 alone,
# the send to itself dropped, counted, and brought again
	./acTest `cat sz.4.1` -O q:1 4 1
	./acTest `cat sz.6.1` -O q:1 -O m:1:0 -u 60000 -n 3 6 1
# seat N-1's first record ending 5 bytes short of the retention's end, less than a record's header: no wrap marker
# fits, and the head, the tail and the floor's walk each step past that end to the start; the retention one record
# of the longest (-M r), each of these blobs' records a fraction of it
	./acTest `cat sz.4.1` -u 285930 -n 12 -M r:e5 4 1
# that record still the oldest when a copy's room walk reaches it: the cut units come past their positions' end, the
# data parts of position 2 to seat N-1 held until its own trace says that position left its live window, then fed,
# the judge requiring the newer copy they make (-O E:-:3:-:b:d:-:2:l:c, a hold, not a drop, so the units come late
# at any host's pace; an exchange cut held to seat N-1's first record brought no unit late on the xeon and lab4).
# Whether a late unit's copy meets
# that record still the oldest is order (the late units against the next record), so the walk past it to the start
# is shown, not judged (check_abandon's -V arm holds that order).  The ring 7/5 of the longest record (-M 7/5r)
# holds fewer of these blobs' records than the run writes, so the records wrap inside it
	./acTest `cat sz.4.1` -u 285930 -O E:-:3:-:b:d:-:2:l:c -n 12 -M 7/5r:e5 4 1
# and a recover leg's key walk stepping past it: seat 0 deaf for a phase, seat N-1's records serving it back
# (its phases in ticks of the derived tick, the counts it was set at under a pinned tick, and its abandon in sweeps);
# the same ring, seat N-1's first record ending short of its end and the records served to seat 0's deaf phase after
# it, so a key walk from that tail steps past the end to the start where the tail is still held (order: shown, not
# judged)
	./acTest `cat sz.4.1` -u 285930 -A 22 -n 10 -M 7/5r:e5 -T '0t=*/3t=010203121321233132/32t=*' 4 1
# seat N-1's huffman streams given too little room, as huf.h's contract allows: each distribution's encode made again
# in the room it asks, and its second proposal refused as too long and asked again; then that room's allocation refused
	./acTest `cat sz.4.1` -O h:2 -n 4 4 1
	./acTest `cat sz.6.1` -O h:2 -O m:6:1 -u 60000 -n 3 6 1
# the caller's stop from inside a callback: seat N-1 quiet in its trace callback at its own leg's abandon, the pass
# going on quiet; the quiet left to its egress hook, taken inside its next send, its egress open (-X 0), the put
# after meeting it; and inside its first ask, that launch's distribution refused after and the launch taken again quiet
	./acTest `cat sz.4.1` -O Q -Y -y 0 -x 100 -A 22 -n 3 4 1
	./acTest `cat sz.4.1` -O Q:e -x 100 -X 0 -A 22 -n 3 4 1
	./acTest `cat sz.4.1` -O Q:1 -O m:6:0 -n 4 4 1
# one memory site refused at its first reach and at its next ones (-O m:p:k:r), so a refusal earlier in a call meets
# the work's later entries in that call: a position's leaving refused, then the window's check; its own value
# broadcast's remake refused, then its own leg found abandoned again
	./acTest `cat sz.4.1` -O m:9:2:20 -n 6 4 1
	./acTest `cat sz.4.1` -O m:9:5:10 -Y -y 0 -x 100 -A 22 -n 3 4 1
# member 1's data parts to seat N-1 held until it keeps 1 under threshold at the window's end, then fed while its memory
# refuses the leaving: 1 reported while live, its own unit's leg holding the position; member 2's held past that
# position's leaving, so the kept assembly holds 1 reported beside 2 kept (a datagram carrying both waits for both)
	./acTest `cat sz.4.1` -n 3 -A 22 -O m:9:3:12 -O E:-:3:-:b:d:1:0:u:r -O E:-:3:-:b:d:2:2:l:k 4 1
# a seat dead for the whole run, small passes between the ticks: what they say again goes to the dead seat, and next to
# nothing to a live one (-O n:p).  On the executor, at an answer the arm sets: a base tick fits a tick by the physics
	./acTest -V 1:20000 -W 2500000 -F 508 -S 100/20 -x 9999 -A 16 -n 2 -O n:p 4 1
# the caller's clock wrapping ninety-eight seconds in, as ac.h allows, across a returner's recover legs from the records:
# past its cut's end, held to the others' let-go of its first position, and before its last fold, as the judge expects.
# On the executor: from that end to that fold is under a tick, no mark to set a real host's clock by
	./acTest -V 1:20000 -W 2500000 -F 508 -O c:98 -x 60 -7 -n 8 -A 22 4 1
# the kept table first grown to one entry: a returner's recover legs keep more positions than that at once
	./acTest `cat sz.4.1` -O k:1 -x 90 -7 -1 2 -n 12 -A 22 4 1
# and grown at a leaving, not at a late arrival building a record's kept instance: seat N-1's search of member 0
# refused (-O s:0), so each position it leaves is kept with its record, member 0 owed, and the kept positions outgrow
# one entry; -4 100 (seat 2 hearing no agreement before tick 100) moves the order so a leaving meets the table full
# (without it a late arrival does, at seeds 1 to 8).  Seat 2's rows at positions 1 and 2 are held from seat 3 from its
# fold of each until it leaves, and seat 1's descriptions of position 1 from seat 2 as long, so seat 2 asks seat 3's records
	./acTest -V 1:20000 -W 2500000 -F 508 -4 100 -n 12 -A 22 -O k:1 -O s:0 -O n:k -O E:2:3:-:-:-:-:1:f,l@3/1 -O E:1:2:r:b:n:-:1:l@3/1 -O E:2:3:-:-:-:-:2:f,l@3/2 4 1
# a search refused at its pool while no sign part of member 0 is held, then a rotation's sign part giving its verdict:
# the search still owed with its verdict set; the legs' abandon past the cut as for the first -C 1 above
	./acTest `cat sz.4.1` -C 1 -U 40 -O p:0 -n 2 -A 82 4 1
# the framer passing what its tag would refuse (-l) under a recording's replays (-I): a returner's row on this seat's own
# recover leg at a position folded here with nothing kept
	./acTest `cat sz.4.1` -l -I 4 -q 90 -n 6 -A 22 4 1
# the dealer's flipped share among the T + 2 or more at the first search, its 20 KB data parts behind its sign parts:
# the outside shares some on the subset's polynomial, not all
	./acTest `cat sz.7.2` -f 2 -u 60000 -n 2 7 2
# every exchange sign part spoiled and the data parts in turn whole, flipped and short: a second data part ahead of its
# sign part, the same length and other bytes, against the one stashed
	./acTest `cat sz.4.1` -b 24 -n 4 4 1
# seat N-2 kept out of later subsets (-b 4) and seat N-1 cut: a description flipped at seat 0's bit names fewer than N - t
	./acTest `cat sz.7.2` -b 68 -2 -x 60 -7 -n 4 -A 22 7 2
# a laggard (-z) whose subset comes before its own launch, seat 0's part reaching it only past the exchange's cut, the
# legs' abandon past it as for the first -C 1 above
	./acTest `cat sz.4.1` -C 1 -U 40 -z 22 -n 2 -A 82 4 1
# the knobs no other arm sets: the state trace through the caller's callback (its lines to /dev/null), over a cut so a
# subset leaves a seat out; a tick set short of twice the host's answer sz.4.1 declares or of 5 crossings of -L,
# its talk then the whole tick, and the abandon twice the floor that short tick counts to, 31
	./acTest `cat sz.4.1` -t -x 60 -7 -n 4 -A 22 4 1 > /dev/null
	./acTest `cat sz.4.1` -r 40 -L 25 -A 62 4 1
# this seat's memory refusing a member's search past its keeping: the seat holds the member kept and unreported,
# slow, not stopped, and says so at its stop
	./acTest `cat sz.4.1` -O S:2 -n 6 4 1
# beside it a Byzantine seat whose first copy of each row is under its proof and every later one under a proof that fails: its recover legs toward seats 0 and 1, its parts withheld there,
# run to their count with the member kept short, and its INITIAL again is refused unproved where a proved one would start the leg again; its echo is not counted on, so 8 1.
# On the executor: whether its INITIAL again meets a leg at its count while the member is still kept is order.
# Seats 0 and 1's rows at position 2 are held from it from its fold there until it leaves, so those legs are its record's
	./acTest -V 1:20000 -W 2500000 -F 508 -b 2048 -2 -u 60000 -n 3 -o w -O E:0:6:-:-:-:-:2:f,l@6/2 -O E:1:6:-:-:-:-:2:f,l@6/2 8 1
# and with seat 0's framer full the first 30 of every 200 turns of its loop, as a burst on its uplink
# leaves it: no Put asked, the message held for a later one.  What a send left in hand across calls meets is shown,
# not judged: it is order (of seeds 1 to 16, seed 2 alone passes a leg's reply over, and none makes a recover leg again
# with a send in hand)
	./acTest -V 1:20000 -W 2500000 -F 508 -b 2048 -2 -u 60000 -n 3 -o w -O F:0:200:30 -O E:0:6:-:-:-:-:2:f,l@6/2 -O E:1:6:-:-:-:-:2:f,l@6/2 8 1
# a payload signed at its first payload's slot, the dealer in the subsets of the first two by the hold:
# refused unverified where its value is held, past a signature at seat 0, sent no value of it
	./acTest `cat sz.4.1` -f 11 -6 2 -n 6 4 1
# and a recording of it: each copy refused unproved, and a part again from its offset and a hash where its value is held
	./acTest `cat sz.4.1` -f 11 -J 4 -6 2 -n 6 4 1
# its third payload at its first payload's slot, below the second's, the dealer in the subsets of the first three by the hold:
# refused the same way
	./acTest `cat sz.4.1` -f 12 -6 3 -n 6 4 1
# a salted dealer whose accomplice forwards its part to one seat alone: one outcome at every seat
	./acTest `cat sz.7.2` -f 5 -a -n 4 7 2
# and seat 0's memory (a correct seat's, -O w) refusing its search's key table growth over the salted dealer's keys
	./acTest `cat sz.7.2` -f 5 -a -O m:10:12 -O w:0 -n 4 7 2
# a dealer whose shares are bad but the last T, at thirteen seats, where its search's try budget may be spent:
# seats 0..t-1 hold their own INITIALs to their folds of positions 1 and 2, so the dealer is in those subsets
	./acTest `cat sz.13.4` -f 5 -6 2 -n 2 13 4
# a dealer's shard not a codeword: its proof verifies, only the re-encode at threshold tells, no message
	./acTest `cat sz.4.1` -f 1 -n 6 4 1
# and at a message length whose flipped high bits make the bad subset's decode the shorter, so a good one grows the try
	./acTest `cat sz.4.1` -f 1 -u 300 -n 6 4 1
# a dealer's share a bit off: no message, its commitment inconsistent
	./acTest `cat sz.4.1` -f 2 -n 6 4 1
# a dealer's leaves bound to each other's points: its units refused at receive, at the sssMk leaf
	./acTest `cat sz.4.1` -f 3 -n 6 4 1
# a dealer's padding byte flipped after the parity: the re-encode differs, no message
	./acTest `cat sz.4.1` -f 6 -n 6 4 1
# a dealer's shard of one leaf and share of another: T good shares need not be T good shards, no message
	./acTest `cat sz.4.1` -f 9 -n 6 4 1
# a two-faced dealer: its apex in a rotation's shape refused at seat 0, the message from the legs
	./acTest `cat sz.4.1` -f 7 -n 3 4 1
# a split dealer: its apex signed by its successor refused at seat 0, the message from the legs
	./acTest `cat sz.4.1` -f 8 -n 3 4 1
# a dealer signing one apex at two slots: the second refused at seat 0, the message from the legs
	./acTest `cat sz.4.1` -f 10 -n 3 4 1
# a dealer with two values for one position: the second's sign part held at seat 1 ahead of any INITIAL and the
# first's replacing it; seat 0, holding the second's INITIAL, echoes nothing, and once the first is accepted holds its unit and exchanges it
	./acTest `cat sz.4.1` -f 13 -n 6 4 1
# and seat t sent nothing past the second value's sign part: it holds that part at its own leaf through the search,
# the record and the reports, never replaced, its message the others' parts'
	./acTest `cat sz.6.1` -f 13:h -n 6 6 1
# and every member's data parts to seat t held at position 2 until it leaves: each kept, their units landing at the
# kept assembly copy the record again, which meets the dealer's sign part under the second apex
	./acTest `cat sz.6.1` -f 13:h -n 6 -O E:-:1:-:b:d:-:2:l:c 6 1
# and sent the second value's whole unit, sign and data parts, then nothing: holding that unit, it opens its SUBSET
# legs under the first value the others carried it to, and leads none for the dealer
	./acTest `cat sz.6.1` -f 13:w -n 6 6 1
# and the dealer's exchanged data parts to seat t held at position 2 until it leaves, the dealer kept with the second's
# unit, while seat 2, lacking member 3's sign part there until seat t keeps the position, stays at it: its rows meet
# seat t's record, whose recover legs and their count pass the member held under another apex
	./acTest `cat sz.6.1` -f 13:w -n 6 -O E:-:1:l:b:d:5:2:l:k -O E:-:2:-:b:s:3:2:k@1 6 1
# and member 3's sign parts to seat 1 held at position 2 until the dealer's own recover leg opens there: that leg's
# parts meet the second's unit at the framer's question, and its sign part replaces the second's, said at seat 1
# before position 2 leaves its window (after it at another order: seed 1 has that, so this arm runs at seed 2)
	./acTest -V 2:20000 -W 2500000 -F 508 -f 13:w -n 6 -O E:-:1:-:b:s:3:2:o5:x 6 1
# and its first value's INITIALs to seat t dropped four ticks: that value's unit lands where seat t holds the second's sign
# part and no (initial, v), a second apex refused at once
	./acTest `cat sz.4.1` -f 13:i -n 6 4 1
# and the second value signed at the first's slot, two values at one offset, which a collision of the sign role's hash
# would also give the dealer: the same judges, the agreement keeping the first, and seat t's replacement made at that
# one offset (under plain -f 13 and -f 13:i the part replaced is at the next)
	./acTest `cat sz.4.1` -f 13:o -n 6 4 1
# a dealer signing one header under both its keys at one slot: the successor's value refused at seat 0, past its
# signature, as not the value accepted, the message from the legs
	./acTest `cat sz.4.1` -f 14 -n 3 4 1
# a dealer signing its payload's apex at slot 0 too, dealt to seat 0 in the payload's shape with no INITIAL: refused
# at seat 0 by its slot, ahead of every root, the message from the legs, where that copy lands before seat 0 accepts
# the dealer's value from the others' readies (after it, refused unchecked as not under the value: with no jitter,
# every seed tried)
	./acTest -V 1:20000 -W 2500000 -F 508 -f 15 -n 3 4 1
# a dealer that never rotates, its own value's INITIAL to each seat two positions on withheld until that seat is
# there, then sent as its sign part of position 2: no successor's root to try it under, refused at its high water
# ahead of the signature where it lands at a seat that has folded the position (not one that holds it ahead), at
# either fault, and at -f 15 by the slot rule too
	./acTest -V 1:20000 -W 2500000 -F 508 -f 7 -b 524288 -n 3 4 1
	./acTest -V 1:20000 -W 2500000 -F 508 -f 15 -b 524288 -n 3 4 1
# a dealer that never rotates, seat 6, and seat 5 beside it (-b 524288 -2): its exchange legs replayed, the INITIAL of an
# earlier position and its sign part, and seat 0 held from the dealer's value at positions 4 and 5
# until seat 1 folds the next: seat 0 opens the dealer's leg under the old value and refuses the part
# at the high water as an exchange unit
	./acTest `cat sz.7.2` -s 3 -f 7 -b 524288 -2 -n 5 -O E:-:0:d:-:-:6:4:f@1/5 -O E:-:0:d:-:-:6:5:f@1/6 7 2
# a dealer signing slot 0 again, a second rotation of its first context under another successor: refused at the
# slot rule, and past the fold of its next payload, where the slot rule holds no longer, from the book
	./acTest `cat sz.4.1` -f 16 -n 4 4 1
# its rotation presented again in its first payload's place, the same successor at slot 0: the value at its high
# water presented again, folded as its member at every seat
	./acTest `cat sz.4.1` -f 17 -n 6 4 1
# its first payload dispersed with its message let go, the empty message, which an honest seat says as a noop: delivered
# as that, and with the others paused (-Z) so it is seat 0's first search, seat 0's memory (-O w) refusing its re-encode;
# the pause from the go to each paused seat's own fold of that position, 2 (-Z 0:f2), a state
	./acTest `cat sz.4.1` -f 18 -Z 0:f2 -O m:10:15 -O w:0 -n 4 4 1
# the end called by t seats alone: no end
	./acTest `cat sz.4.1` -E 1 -n 2 4 1
# the end called at a different link by every seat: one end, one final hash
	./acTest `cat sz.4.1` -e 1 -n 2 4 1
# the same, seat 0's own sign part of its end noop at position 3 and member 1's data parts held from seat 2 until that position leaves: seat 2 folds the noop from the exchange, records no part of it and keeps the assembly, so the late parts land past the record and its copy adds the noop carrying the end
	./acTest `cat sz.4.1` -e 1 -n 2 -O E:0:2:d:b:s:0:3:l -O E:-:2:-:b:d:1:3:l:c 4 1
# the caller's error: seat 3's first message asked answered one byte past the bound, refused once and the noop
# proposed in its place, the message asked again and agreed at the next launch
	./acTest `cat sz.4.1` -u 200:1 -n 3 4 1
# the end called inside seat 3's first ask, then a message given: the seat lets it go and proposes the noop
# carrying the end in its place, so nothing it signs from the call is unmarked
	./acTest `cat sz.4.1` -e 1:p -n 2 4 1
# a seat cut once its value of the ending link is out until the others have let go of that link, its value in the
# subset: it learns the link from their records
	./acTest `cat sz.4.1` -y e -x 40 -7 -n 2 4 1
# a seat dead for a whole chain, back in the next, dealt afresh from its final hash
	./acTest `cat sz.4.1` -x 999 -n 2 -R 4 1
# the network's copies of every datagram: refused unread, an HMAC for what was said and none for the copies
	./acTest `cat sz.4.1` -J 4 -n 4 4 1
# the network's recording of older traffic played back, under names live and retained: no HMAC and no recover leg for it
	./acTest `cat sz.4.1` -I 2 -n 12 -A 22 4 1
# the same on a chain idling at a folded head, where nothing names past it and only a seat's own HOLDING says it is owed nothing:
# the pause from position 3's first fold (-Z f3), inside the chain, for three hundred ticks, past every abandon there
	./acTest `cat sz.4.1` -I 2 -i -Z f3:300 -n 8 -A 22 4 1
# a returner under a recording of recover legs' INITIALs, which no tag refuses: the copies hold no position past its fold and let-go, so it ends
	./acTest `cat sz.4.1` -I 64 -h -x 45 -7 -n 8 -A 22 4 1
# a returner whose recover descriptions are held off until every holder's leg has met its machine there at its count: the
# machines started again at the position it has not folded, so its HOLDING retires each holder's leg
	./acTest `cat sz.4.1` -x 90 -7 -1 2 -n 12 -A 22 4 1
# and its agreements at their count held from their let-go where another seat's recover leg has a machine: the
# judge's, a recover leg's INITIAL again at its machine at its count at a position folded, the agreement not let go.
# The order is the scenes': seat 1's leg parts held from it until position 1 leaves, its machines of seat 1's legs
# left to their count unanswered, and seat 3's rows naming position 1 held from seat 1 from its legs' start until
# its record's machines are let go, so seat 1 starts them again past them.  On the executor: on a real host whether
# that INITIAL meets the agreement still held is order
	./acTest -V 1:20000 -W 2500000 -F 508 -x 120 -7 -1 1 -n 12 -A 22 -O L -O E:1:3:r:b:-:-:1:l -O E:3:1:-:-:-:-:1:R3@1,M@1 4 1
# a faulty dealer's consistent wrong bytes reach a seat at threshold under its record, and the rest are never dealt: an abandon on, its last pass, and it launches
	./acTest `cat sz.4.1` -f 4 -N 60 -n 3 -A 22 4 1
# a seat with every word on its own broadcasts heard and nothing to fold on owes no re-send: it says its value again at its abandon, and the others' recover legs carry it
	./acTest `cat sz.4.1` -3 60 -n 14 -A 22 4 1
# a seat that folded with no unit to carry is a returner's second description: it says it alone, with no leg, and again when its first is lost and that seat asks again
	./acTest `cat sz.4.1` -4 100 -n 12 -A 22 4 1
# and seat 2's rows at position 1 held from seat 1 until that position leaves seat 1's live window: the description alone is the record's
	./acTest `cat sz.4.1` -4 100 -n 12 -A 22 -O E:2:1:-:-:-:-:1:l@1/1 4 1
# the same with seat 0 the seat that asks: the first member of the subset the description names, which it skips for the next
	./acTest `cat sz.4.1` -4 100:a -n 12 -A 22 4 1
# that description owed again and waiting while its record is let go: it goes with the record, never read from it
# freed; the ring 15/8 of the longest record (-M 15/8r) holds fewer of these blobs' records than the run writes, so
# the record it waits on is let go inside it.  Whether one is owed then is order (seat 2's
# next ask against the answer to its last: on lab4 and lab6 it asked twice, both answered, none owed), so that count
# is shown, not judged; the judge is that seat 1 says none past the wait
	./acTest `cat sz.4.1` -4 100 -0 2 -n 12 -A 22 -u 571860 -M 15/8r 4 1
# and seat 1's descriptions beside its recover legs of position 1 to seat 2 held until seat 1 folds position 11: a
# description seat 1 owes seat 2 is still owed when its record is let go, at seeds 1 to 8, so that count is judged
# (-u 235964, the longest message at 508 bytes)
	./acTest -V 1:20000 -W 2500000 -F 508 -4 100 -0 2 -n 12 -A 22 -u 235964 -M 15/8r -O E:1:2:r:b:n:-:1:f@1/11 -O n:g 4 1
# and owed with the chain ended there, every seat calling the end at its first fold, seat 1's descriptions to seat 2
# cut until the tick after its last link has left its live window: the description still said past it, each tick of the
# end run seat 2 asks, beside the last link's own said to it unasked
	./acTest `cat sz.4.1` -4 100:e -e 0 -n 1 -A 22 4 1
# a seat that is no member of the last link, every member's own unit of it held from seat 0 and member 5's data parts too, until seat 0 is asked for a description past the end's abandon: its record holds no unit, its assembly is kept, and a row asking for that description after the end run's abandon is refused
	./acTest `cat sz.7.2` -s 3 -e 1 -n 1 -6 6 -A 22 -I 2 -O E:2:0:-:b:-:2:6:z -O E:3:0:-:b:-:3:6:z -O E:4:0:-:b:-:4:6:z -O E:5:0:-:b:-:5:6:z -O E:6:0:-:b:-:6:6:z -O E:-:0:-:b:d:5:6:z 7 2
# a dealer past a position, still re-sending its unit, reaches a seat whose machines of it are gone: the record takes it, and only that brings a seat a member short to T
	./acTest `cat sz.6.1` -5 1 -n 3 -u 60000 6 1
# and seat 0 dealt the dealer's INITIAL and sign part, its data part only once back: the record holds the member
# without its shard, and the late shard finds the record lacking it
	./acTest `cat sz.6.1` -5 2 -n 3 -u 60000 6 1
# a seat holding the gate's key whose every proof fails: each a counted discard, at the live machines, at the rows held ahead and at a record, one of two faulty seats beside a seat cut until the others let go
	./acTest `cat sz.7.2` -b 128 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's tags of shapes no correct seat sends, each check of the parse in turn: malformed or not its initiator's
	./acTest `cat sz.4.1` -b 256 -P 20 -n 4 4 1
# the same seat's rows of its broadcasts and legs under a value a bit off, and a recover leg no seat asked for: an INITIAL under another value, at the live machines and at a record; and rows of broadcasts their receivers have not begun, one of two faulty seats beside a laggard
	./acTest `cat sz.7.2` -b 1536 -2 -z 22 -n 4 7 2
# and the recover legs it starts toward a seat cut from the agreement, naming members the record does not hold
	./acTest `cat sz.7.2` -b 512 -2 -q 90 -n 6 -A 22 7 2
# the same, every datagram of seat 6's to seat 5 held until seat 5's position 1 leaves its window: seat 5 leads
# recover legs toward seat 6, whose position 1 is still live (-q), so a leg's INITIAL under the value a bit off is
# fed there beside the held unit and the description, and every later copy of the unit meets that leg under it
	./acTest `cat sz.7.2` -b 512 -2 -q 90 -n 6 -A 22 -O E:6:5:-:-:-:-:0:l@5/1 7 2
# the same hold without the cut, and seat 5's recover-leg INITIALs at position 1 held from seat 6 until seat 6's
# position 1 leaves its window: a member's leg's INITIAL under the value a bit off is then refused at seat 6's record,
# which holds the member's own value, also where seat 5's legs reach their count before that position leaves there
	./acTest `cat sz.7.2` -b 512 -2 -n 6 -A 22 -O E:6:5:-:-:-:-:0:l@5/1 -O E:5:6:r:i:-:-:1:l 7 2
# the same seat's first copy of each row under its proof and every later one under a proof that fails: a copy refused wherever it would move what the first opened or held
	./acTest `cat sz.7.2` -b 2048 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's recover legs' data parts and descriptions under a proof that fails, all else under its own: each refused where it would complete what the rest began
	./acTest `cat sz.7.2` -b 4096 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's recover legs to the returning seat, each whole there with its INITIAL fed while the description it waits on is
# held back: once held, the legs' copies, but the one that carried it, unproved, each refused where a proved one would feed it
	./acTest `cat sz.7.2` -b 34816 -2 -x 90 -7 -n 4 -A 22 7 2
# its recover leg of X to the returning seat at position 1, where that seat has no high water yet: X's noop of position 2 first in the place of
# the leg's sign part, held, its descriptions there held off until then; then the leg's INITIAL and its own part, which replaces the one held
	./acTest `cat sz.7.2` -b 65536 -2 -x 60 -7 -n 1 -A 22 7 2
# and X's sign parts from every honest carrier held from the returner until it DISCOVERs: its fold searches the exchange
# store for a part under X's value and meets the noop first
	./acTest `cat sz.7.2` -b 65536 -2 -x 60 -7 -n 1 -A 22 -O E:0:6:-:b:s:0:1:D -O E:1:6:-:b:s:0:1:D -O E:2:6:-:b:s:0:1:D -O E:3:6:-:b:s:0:1:D -O E:4:6:-:b:s:0:1:D 7 2
# the same with the Byzantine seat at seat 0, the lowest leaf, its noop of member 1's, and member 1's own sign part held from seat 6 until seat 6 reports member 1: the report's search meets the noop first and goes on to a part under the value
	./acTest `cat sz.7.2` -b 65536 -2 -O b:0 -x 60 -7 -n 1 -A 22 -O E:1:6:-:b:s:1:1:r1 7 2
# a seat that hears no agreement holds every unit and still lacks the description: it is carried
	./acTest `cat sz.4.1` -q 90 -n 6 -A 22 4 1
# a member's own data part reaching two seats and held from a third until that seat's position leaves its live
# window, then fed: its unit, late, on its own broadcast, in that seat's record, the judge requiring the newer copy
# (-O E:3:2:d:b:d:3:2:l:c, a hold, not a drop; the tick-phased links it had, from a pinned tick, brought no unit late
# on lab3 or lab6)
	./acTest `cat sz.4.1` -n 10 -j -O E:3:2:d:b:d:3:2:l:c 4 1
# what the framer would refuse from a tag, asked and not obeyed: nothing of it moves a seat
	./acTest `cat sz.4.1` -l -I 2 -n 12 -A 22 4 1
	./acTest `cat sz.4.1` -l -q 90 -n 6 -A 22 4 1

# the long arms, each waiting out patience and abandons many times over on
# the loopback, then ones that pin defects fixed here; two run on the
# executor, the ring's copy walk (long for its blobs' records alone) and
# an agreement let go with a send of it in hand
check_abandon: acTest acSize $(SIZES_ABANDON)
# a seat cut past the others' machines, carried back by their recover legs and DISCOVER; -A 22, so at a sizing of a
# shorter abandon too the others are still running at the cut's end
	./acTest `cat sz.4.1` -x 90 -7 -n 4 -A 22 4 1
# a seat healed on ingress first, completing on the others' re-sends alone, as the judge expects: the others re-send
# position 1's agreement rows to it until their abandon's count, -A 64 ticks from the go; its ingress heals at 40,
# inside that count by more than the least abandon (a few ticks at a sizing's, above) its own agreement then
# takes to its subset on n - t alone, and its egress at 64, the others' count, so the fold comes with nothing said
	./acTest `cat sz.4.1` -x 40 -X 64 -n 2 -A 64 4 1
# a seat frozen as a stopped process, with a small host's socket buffer (-G: FreeBSD gives a UDP socket 42080 bytes),
# the bytes that arrive while it is frozen against that buffer
	./acTest `cat sz.4.1` -y 0 -Q 5 -G 42080 -A 22 -n 16 4 1
# the frozen seat at seven seats
	./acTest `cat sz.7.1` -y 0 -Q 6 -G 42080 -n 18 7 1
# a seat recovering across the retention's wrap, at a 508-byte datagram and the ring of ten records above:
# its cut held until every other seat has made eleven records, none yet let go (-x r11, a state), so it rejoins from
# the first while the others' heads overwrite their tails; the judge requires the first held at the cut's end and a
# record let go while it is still behind.  On the executor, whose order repeats, and at its physics, not a host's
# sizing: on real threads, or at a host's sizing there, the returner can catch up before any record is let go, and the
# run is then without the path
	./acTest -V 1:20000 -W 2500000 -F 508 -D 10 -u 30000 -x r11 -7 -n 45 -M 5/4r 4 1
# a seat cut past the retention itself: partitioned, read from the reports; the ring 11/10 of the longest record
# (-M 11/10r) holds fewer of the others' records than the run writes, so they wrap past the seat's last position
# inside it
	./acTest `cat sz.4.1` -x 130 -n 18 -A 22 -M 11/10r -u 126000 -c 400 4 1
# a seat dead for the whole run at seven seats
	./acTest `cat sz.7.1` -x 999 -A 16 -n 2 7 1
# directed links at three seats, t = 0: dark, one-way links, dark again, a pair both ways, then every link
# (its phases in ticks of the derived tick, the counts it was set at under a pinned tick, and its abandon twice
# the schedule, so no agreement launched at the go stops before every link is up)
	./acTest `cat sz.3.0` -A 281 -n 6 -T '0t=/23t=01/47t=0212/70t=/93t=0110/117t=0221/140t=*' 3 0
# directed links at four seats: dark, one-way links, dark again, a pair both ways, then every link
# (its phases in ticks of the derived tick, the counts it was set at under a pinned tick, and its abandon twice
# the schedule, as above)
	./acTest `cat sz.4.1` -A 127 -n 6 -T '0t=/11t=01/21t=0123/32t=/42t=0110/53t=01100221/63t=*' 4 1
# three seats that hear each other, the fourth dark, then hearing and not heard, then heard
# (its phases in ticks of the derived tick, the counts it was set at under a pinned tick, and its abandon in sweeps)
	./acTest `cat sz.4.1` -A 22 -n 10 -T '0t=010210122021/60t=010210122021031323/90t=*' 4 1
# a seat cut past the others' machines over a longer chain
	./acTest `cat sz.4.1` -x 90 -7 -n 10 4 1
# a member's own shard landing after its position left the live window, at a one-record retention (-M r).  Here and
# in the other late-unit arms position 2's data parts to seat N-1 are held until its own trace says that position
# left its live window, then fed, and the judge requires the newer copy of its record they make (-O E ...:2:l:c)
	./acTest `cat sz.4.1` -u 571860 -O E:-:3:-:b:d:-:2:l:c -n 6 -M r 4 1
# a kept position's copy whose room crosses the ring's wrap: seat 3's first record placed at 521160 and the ring
# wrapping after it, position 2's record at the start, so its first copy walks the first record to the wrap and
# steps to the start; position 2's units held past its window as above
	./acTest `cat sz.4.1` -u 285930 -O E:-:3:-:b:d:-:2:l:c -n 12 -M r:521160 4 1
# a copy's room walk past a record ending 5 bytes short of the retention's end (check's -M 7/5r:e5 arm shows it, not
# judged, that a late unit's copy meets that record still the oldest being order): position 3's data parts to seat N-1
# held past its window too, the ring 8/7 of the longest record, and 2^8 slots a signing context, as the sizings take
# (at the default four, a rotation every fourth position, some seeds miss), so a copy walks past it at seeds 1 to 8
	./acTest -V 1:20000 -W 2500000 -F 508 -s 8 -u 235964 -O E:-:3:-:b:d:-:2:l:c -O E:-:3:-:b:d:-:3:l -n 12 -M 8/7r:e5 -O n:w 4 1
# and every allocation of the seat's own refused once, its record's and its kept assembly's among them
	./acTest `cat sz.4.1` -O m -u 571860 -O E:-:3:-:b:d:-:2:l:c -n 6 -M r 4 1
# a send in hand of machines started again from the oldest record, the framer full, as a newer copy's room lets that
# record go; the ring 9/5 of the longest record (-M 9/5r) holds three of these blobs' records and not a fourth, so the
# newer copy's room must let the oldest records go
	./acTest `cat sz.6.1` -u 571860 -x 1 -8 -n 4 -A 64 -M 9/5r 6 1
# and the same framer held between passes too, so a kept position whose every member is reported meets its send
# in hand as it would be let go, and stays, where the order brings the hold between passes; else -8's own outcome
	./acTest `cat sz.6.1` -u 571860 -x 1 -8 -O H -n 4 -A 64 -M 9/5r 6 1
# an agreement let go with a send of it in hand: check's -O Q arm on the executor, where seats 0 to 2 (seat 3 is
# quiet) let position 1's agreement go at the work after the step that brought its subset past the count, that
# step's send in hand, its message held for the framer and the rest of its recipients dropped (ac.c asserts that
# no send of an agreement let go begins, nor is a sweep of it asked)
	./acTest -V 1:20000 -W 5000000 -F 508 -O Q -Y -y 0 -x 100 -A 22 -n 3 -O n:h 4 1
# this seat's memory refusing a member's search, the member kept with the record
	./acTest `cat sz.4.1` -O s:2 -n 6 4 1
# the memory refused at the search's pool, the shard landing late
	./acTest `cat sz.4.1` -u 60000 -O E:-:3:-:b:d:-:2:l:c -O p:2 -n 6 4 1
# and at the longer datagram: the last link's rows held ahead carry it
	./acTest `cat sz.4.1.d4096` -u 60000 -O E:-:3:-:b:d:-:2:l:c -O p:2 -n 6 4 1
# the end at a seat whose memory refused a member of the last link
	./acTest `cat sz.4.1` -e 1 -O s:2 -n 2 4 1
