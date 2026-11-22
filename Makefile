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
SEATOBJ = rsecFrm.o halfsiphash.o $(ABAP)/bkr94acs.o $(ABAP)/bracha87Fig1.o $(RSEC)/rsec.o $(RSEC)/rsecMk.o $(SSS)/sss.o $(SSS)/sssMk.o $(MLS)/mls.o $(HUF)/huf.o
# a caller deals it the hash suites: the example two, the harness five
EXINC = -I$(RMD128) -I$(RMD160)
EXOBJ = $(RMD128)/rmd128.o $(RMD160)/rmd160.o
TESTINC = $(EXINC) -I$(SHA256) -I$(SHA3)
TESTOBJ = $(EXOBJ) $(SHA256)/sha256.o $(SHA3)/sha3256.o $(SHA3)/sha3512.o

all: ac.o acUDP acTCP

clean:
	rm -f ac.o acTest.o rsecFrm.o halfsiphash.o

clobber: clean
	rm -f acUDP acTCP acTest rsecFrmTest

# the library: one seat
ac.o: ac.c ac.h acTest.h rsecFrm.h halfsiphash.h $(ABAP)/bracha87Fig1.h $(ABAP)/bkr94acs.h
	$(CC) $(CFLAGS) $(LIBINC) -c ac.c

# the examples: an operator launching N seats as processes, over UDP and over TCP
acUDP: example/acUDP.c ac.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acUDP example/acUDP.c ac.o $(SEATOBJ) $(EXOBJ)

acTCP: example/acTCP.c ac.h halfsiphash.h ac.o $(SEATOBJ) $(EXOBJ)
	$(CC) $(CFLAGS) $(EXINC) -o acTCP example/acTCP.c ac.o $(SEATOBJ) $(EXOBJ)

rsecFrm.o: rsecFrm.c rsecFrm.h $(RSEC)/rsec.h
	$(CC) $(CFLAGS) -I$(RSEC) -c rsecFrm.c

halfsiphash.o: halfsiphash.c halfsiphash.h
	$(CC) $(CFLAGS) -c halfsiphash.c

rsecFrmTest: test/rsecFrmTest.c rsecFrm.h rsecFrm.o halfsiphash.h halfsiphash.o $(RSEC)/rsec.h $(RSEC)/rsec.o
	$(CC) $(CFLAGS) -I$(RSEC) -o rsecFrmTest test/rsecFrmTest.c rsecFrm.o halfsiphash.o $(RSEC)/rsec.o

# the library with its test hooks, and the harness bound to it; the hooks'
# TESTASSERTs are assert(3), so with -DNDEBUG they check nothing
acTest.o: ac.c ac.h acTest.h rsecFrm.h halfsiphash.h $(ABAP)/bracha87Fig1.h $(ABAP)/bkr94acs.h
	$(CC) $(CFLAGS) $(LIBINC) -DAC_TEST -c -o acTest.o ac.c

acTest: test/ac.c ac.h acTest.h acTest.o $(SEATOBJ) $(TESTOBJ)
	$(CC) $(CFLAGS) $(LIBINC) $(TESTINC) -DAC_TEST -o acTest test/ac.c acTest.o $(SEATOBJ) $(TESTOBJ) -lpthread

check: rsecFrmTest acTest
# the datagram framer's own test
	./rsecFrmTest
# four seats, t = 1: every seat's rotation, then the end
	./acTest -W 2500000 4 1
# every other kdf suite the harness takes, its keyed HMAC on every message
	./acTest -W 2500000 -k rmd128 4 1
	./acTest -W 2500000 -k sha256 4 1
	./acTest -W 2500000 -k sha3256 4 1
	./acTest -W 2500000 -k sha3512 4 1
# ten positions and the end: seven messages a seat, the rotations its signing context is due between them
	./acTest -W 2500000 -n 10 4 1
# the smallest signing context: a rotation every other slot, switching contexts
	./acTest -W 2500000 -n 6 -s 1 4 1
# no loss at a tick longer than every round trip
	./acTest -W 2500000 -r 950 -n 10 4 1
# the laggard: its proposals held back past patience, presented again or let go
	./acTest -W 2500000 -z 22 -n 10 4 1
# the laggard across switches of signing context
	./acTest -W 2500000 -z 22 -s 1 -n 12 4 1
# a seat that proposes nothing, its positions launched on the others' rows
	./acTest -W 2500000 -i -n 6 4 1
# the same, the others' agreement rows of position 2 held from seat 3 and seat 3's rows of it from the others until seat 0's position 5 leaves: no recover leg of 2 reaches seat 3, so its launch of 3, with nothing new held ahead since its last launch, looks up the rows held ahead and finds them under its own name
	./acTest -W 2500000 -i -n 4 -O E:-:3:a:-:-:-:2:l@0/5 -O E:3:0:-:-:-:-:2:l@0/5 -O E:3:1:-:-:-:-:2:l@0/5 -O E:3:2:-:-:-:-:2:l@0/5 4 1
# a seat cut off and carried back by the live machines' re-sends
	./acTest -W 2500000 -x 40 -n 2 -A 1200 4 1
# a seat with nothing to say, moved only by the others' rows under names it has not minted
	./acTest -W 2500000 -r 950 -i -n 8 -A 22 -Z 0:8 -y 4 -x 60 4 1
# a retention small enough to wrap under loss, at -F 508 so its parts
# span shards enough to carry parity
	./acTest -W 2500000 -D 10 -n 30 -A 45 -M 250000 -F 508 4 1
# loss in bursts, at -F 508 so a burst leaves trains part arrived
	./acTest -W 2500000 -D 5 -B 200 -F 508 -n 10 4 1
# a socket that pushes back every seventh send: the datagram stays due, the same one sent next
	./acTest -W 2500000 -9 7 4 1
# every datagram held up to 20 ms, a train's fragments reordered: the framer asks once a train and a train refused is
# refused whole, so nothing is left in reassembly and the lossless run reconciles message for message
	./acTest -W 2500000 -L 20 -n 4 4 1
# every seat's ingress table four entries: the others' churn evicts a unit's train in flight, the framer notifies its
# loss, and the seat counts it, charged to its sender, in the lossless reconciliation
	./acTest -W 2500000 -L 0:4 4 1
# and a Byzantine seat's echoes padded to two shards, every fourth: a row's train lost there as a unit's is, notified
	./acTest -W 2500000 -b 131072 -L 0:4 -n 4 4 1
# the whole network dark from the go
	./acTest -W 2500000 -Y -x 12 4 1
# the whole network dark from the first tick after the go
	./acTest -W 2500000 -Y -y 1 -x 12 -n 10 4 1
# the whole network dark past the abandon: agreements outlast their count
	./acTest -W 2500000 -Y -y 0 -x 100 -A 22 -n 3 4 1
# one seat dark past the abandon while the others go on
	./acTest -W 2500000 -y 0 -x 100 -7 -A 22 -n 6 4 1
# a dealer that sends one seat nothing of its own, the exchange toward that seat dark
	./acTest -W 2500000 -C 1 -U 40 -n 2 -A 1200 4 1
# the same past the abandon: that seat alone lets the position go unfolded, and the others' rows played back to it
# there are counted stopped, at it alone
	./acTest -W 2500000 -C 1 -U 40 -n 2 -A 22 -I 2:s 4 1
# the same, that seat's owed agreement rows passed over until its agreement abandons: its own first rows to
# itself land there, counted stopped, the position unfolded
	./acTest -W 2500000 -O D -C 1 -U 40 -n 2 -A 22 -I 2:s 4 1
# the same dealer, member 1's data parts to seat N-1 held at position 2 until it leaves: the record's copy at the
# kept assembly meets seat 0, a member whose own unit it never held
	./acTest -W 2500000 -C 1 -n 3 -A 22 -O E:-:3:-:b:d:1:2:l:c 4 1
# and seat 2 sends seat N-1 no part of seat 0's unit: below T there, the member kept and the record without it, seat
# 0's recover leg of its own value bringing the unit to the record's copy, its sign part ahead of its shard
	./acTest -W 2500000 -C 2 -n 3 -A 64 -u 60000 4 1
# one seat's exchange dark past the abandon: what it was not dealt comes by the others' legs
	./acTest -W 2500000 -U 200 -n 3 -A 64 4 1
# a Byzantine row sender saying HOLDING of nothing
	./acTest -W 2500000 -b 1 -A 74 -n 10 4 1
# the same at 7 2 (-A 22, -n 4): the honest seats ask it again to their count, so a leg's reply owed it is still owed when that leg stops at its count, and the egress passes it
	./acTest -W 2857142 -b 1 -A 22 -n 4 7 2
# a seat's agreement rows under random names: held at the others to the abandon's count of a shape, the rest not
	./acTest -W 2500000 -b 2 -n 10 4 1
# a Byzantine seat's own INITIAL under position 1's name: an initial of another value than the one held, refused
	./acTest -W 2500000 -b 4 -n 4 4 1
# the sign parts it forwards a byte off, in turn anywhere and in the count the signature's structure is read from: refused at the signature and at its structure
	./acTest -W 2500000 -b 8 -n 4 4 1
# and a part carrying the end with its last byte not the end's mark, refused by its shape: met where a returner takes the
# parts from its legs, one of two faulty seats beside a seat cut until the others let go
	./acTest -W 2857142 -b 8 -2 -x 60 -7 -n 4 -A 22 7 2
# the data parts it forwards a byte off: refused at the rsecMk leaf
	./acTest -W 2500000 -b 16 -n 4 4 1
# the parts it forwards a byte short: refused at the length
	./acTest -W 2500000 -b 32 -n 4 4 1
# and where a sign part passes a shard (sha256's, 16852 bytes, past ShardMax 16384 at T 4), its data parts in turn past ShardMax
	./acTest -W 2500000 -H sha256 -b 32 -n 4 10 3
# a noop's or a rotation's sign part it forwards sent as a data part: a shard beside a unit that carries none, refused held past its sign part and ahead of it, and a second ahead unlike the first
	./acTest -W 2500000 -b 8192 -n 4 4 1
# its own rotation's parts at position 1, every other sign part a data part (-b 1048576), held from seat 0 until that
# position leaves its window: the first late sign part's copy puts seat 3 in seat 0's record as a rotation, and a data
# part after it meets that record, which holds seat 3 with none
	./acTest -W 2500000 -b 1048576 -n 4 -O E:3:0:d:b:-:3:1:l 4 1
# its own value broadcast's data parts, every other one a byte off in turn, and every other one it forwards on its exchange legs a byte short: a re-send meeting the unit held already
	./acTest -W 2500000 -b 262144 -n 4 4 1
# its frames under the receiver's own index or a sender past N, refused at the gate before a key is read, and a message the gate passes shorter than its proof
	./acTest -W 2500000 -b 16384 -n 4 4 1
# and with a parity shard a message: the frame of no bytes and no proof then carries the parity's count
	./acTest -W 2500000 -b 16384 -m 1 -n 4 4 1
# its description beside its recover legs to a returner, the one seat that asks for one, in turn a byte off, bits set past N, a member's bit off, a member left out with its hash and one past every bit and value: refused at the tag, the bitmap and the count, and at the value and the subset where the returner holds them as one lands
	./acTest -W 2857142 -b 64 -2 -x 60 -7 -n 4 -A 22 7 2
# the same, every honest seat's description to the returner held from seat 0's fold until the returner holds seat 5's rewritten one: its first held description is the Byzantine seat's, so an honest one lands where a held one differs, before the subset
	./acTest -W 2857142 -b 64 -2 -x 60 -7 -n 4 -A 22 -O E:0:6:r:b:n:-:0:f@0/1,d5 -O E:1:6:r:b:n:-:0:f@0/1,d5 -O E:2:6:r:b:n:-:0:f@0/1,d5 -O E:3:6:r:b:n:-:0:f@0/1,d5 -O E:4:6:r:b:n:-:0:f@0/1,d5 7 2
# a unit landing under a seat's word that it was owed nothing: the word lapses, and that unit brings the returner to threshold
	./acTest -W 2500000 -u 60000 -n 3 -A 60 -o 480 6 1
# and every allocation of the seat's own, the libraries' through the allocator it gives them, refused once, at its first reach: each taken again, the chain and every message as at the others
	./acTest -W 2500000 -O m -u 60000 -n 3 -A 60 -o 480 6 1
# and each of the search's buffers after its first refused alone, so its own refusal decides
	for k in 3 4 5 6 7 8 9 10 11; do ./acTest -W 2500000 -O m:10:$$k -u 60000 -n 3 -A 60 -o 480 6 1 || exit 1; done
# the seat's making refused at each of its allocations and library calls, one a seat, no seat made and nothing kept;
# then a go refused at each framer, the seat as the call found it, going on the third
	./acTest -W 2500000 -O i 4 1
# the hand-back queue from one entry: its growth at every seat, then the growth refused at seat N-1 alone, the send
# to itself dropped, counted, and brought again
	./acTest -W 2500000 -O q:1 4 1
	./acTest -W 2500000 -O q:1 -O m:1:0 -u 60000 -n 3 -A 60 -o 480 6 1
# seat N-1's first record ending 5 bytes short of the retention's end, less than a record's header: no wrap marker
# fits, and the head, the tail and the floor's walk each step past that end to the start
	./acTest -W 2500000 -u 30000 -n 12 -A 64 -M 214410:e5 4 1
# that record still the oldest when a copy's room walk reaches it: the cut units come past their positions' end
	./acTest -W 2500000 -u 30000 -U 600 -V -n 12 -A 64 -M 300000:e5 4 1
# and a recover leg's key walk stepping past it: seat 0 deaf for a phase, seat N-1's records serving it back
	./acTest -W 2500000 -u 30000 -r 950 -A 22 -n 10 -M 300000:e5 -T '0=*/3000=010203121321233132/30000=*' 4 1
# seat N-1's huffman streams given too little room, as huf.h's contract allows: each distribution's encode made again
# in the room it asks, and its second proposal refused as too long and asked again; then that room's allocation refused
	./acTest -W 2500000 -O h:2 -n 4 4 1
	./acTest -W 2500000 -O h:2 -O m:6:1 -u 60000 -n 3 -A 60 -o 480 6 1
# the caller's stop from inside a callback: seat N-1 quiet in its trace callback at its own leg's abandon, the pass
# going on quiet; the quiet left to its egress hook, taken inside its next send, its egress open (-X 0), the put
# after meeting it; and inside its first ask, that launch's distribution refused after and the launch taken again quiet
	./acTest -W 2500000 -O Q -Y -y 0 -x 100 -A 22 -n 3 4 1
	./acTest -W 2500000 -O Q:e -x 100 -X 0 -A 22 -n 3 4 1
	./acTest -W 2500000 -O Q:1 -O m:6:0 -n 4 4 1
# one memory site refused at its first reach and at its next ones (-O m:p:k:r), so a refusal earlier in a call meets
# the work's later entries in that call: a position's leaving refused, then the window's check; its own value
# broadcast's remake refused, then its own leg found abandoned again
	./acTest -W 2500000 -O m:9:2:20 -n 6 4 1
	./acTest -W 2500000 -O m:9:5:10 -Y -y 0 -x 100 -A 22 -n 3 4 1
# member 1's data parts to seat N-1 held until it keeps 1 under threshold at the window's end, then fed while its memory
# refuses the leaving: 1 reported while live, its own unit's leg holding the position; member 2's held past that
# position's leaving, so the kept assembly holds 1 reported beside 2 kept (a datagram carrying both waits for both)
	./acTest -W 2500000 -n 3 -A 22 -O m:9:3:12 -O E:-:3:-:b:d:1:0:u:r -O E:-:3:-:b:d:2:2:l:k 4 1
# the caller's clock wrapping three seconds in, as ac.h allows, across a returner's recover legs from the records
	./acTest -W 2500000 -O c:3 -x 60 -7 -n 8 -A 22 4 1
# the kept table first grown to one entry: a returner's recover legs keep more positions than that at once
	./acTest -W 2500000 -O k:1 -x 120 -7 -1 2 -n 12 -A 22 4 1
# a search refused at its pool while no sign part of member 0 is held, then a rotation's sign part giving its verdict:
# the search still owed with its verdict set
	./acTest -W 2500000 -C 1 -U 40 -O p:0 -n 2 -A 1200 4 1
# a decode that recovers its lost data shard from fewer parity shards than the message carries
	./acTest -W 2500000 -D 10 -m 3 -n 2 4 1
# the framer passing what its tag would refuse (-l) under a recording's replays (-I): a returner's row on this seat's own
# recover leg at a position folded here with nothing kept
	./acTest -W 2500000 -l -I 4 -q 90 -n 6 -A 22 4 1
# the dealer's flipped share among the T + 2 or more at the first search, its 20 KB data parts behind its sign parts:
# the outside shares some on the subset's polynomial, not all
	./acTest -W 2857142 -f 2 -u 60000 -n 2 7 2
# every exchange sign part spoiled and the data parts in turn whole, flipped and short: a second data part ahead of its
# sign part, the same length and other bytes, against the one stashed
	./acTest -W 2500000 -b 24 -n 4 4 1
# seat N-2 kept out of later subsets (-b 4) and seat N-1 cut: a description flipped at seat 0's bit names fewer than N - t
	./acTest -W 2857142 -b 68 -2 -x 60 -7 -n 4 -A 22 7 2
# a laggard (-z) whose subset comes before its own launch, seat 0's part reaching it only past the exchange's cut
	./acTest -W 2500000 -C 1 -U 40 -z 22 -n 2 -A 1200 4 1
# the knobs no other arm sets: the state trace through the caller's callback (its lines to /dev/null), over a cut so a
# subset leaves a seat out; a parity set; a delay past half a tick set short, its talk then the whole tick
	./acTest -W 2500000 -t -x 60 -7 -n 4 -A 22 4 1 > /dev/null
	./acTest -W 2500000 -m 1 4 1
	./acTest -W 2500000 -r 40 -L 25 4 1
# this seat's memory refusing a member's search past its keeping: the seat holds the member kept and unreported,
# slow, not stopped, and says so at its stop
	./acTest -W 2500000 -O S:2 -n 6 4 1
# beside it a Byzantine seat whose first copy of each row is under its proof and every later one under a proof that fails: its recover legs toward seats 0 and 1, its parts withheld there,
# run to their count with the member kept short, and its INITIAL again is refused unproved where a proved one would start the leg again; its echo is not counted on, so 8 1
	./acTest -W 2500000 -b 2048 -2 -u 60000 -n 3 -A 60 -o 480 8 1
# a payload signed at its first payload's slot, the dealer in the subsets of the first two by the hold:
# refused unverified where its value is held, past a signature at seat 0, sent no value of it
	./acTest -W 2500000 -f 11 -6 2 -n 6 4 1
# and a recording of it: each copy refused unproved, and a part again from its offset and a hash where its value is held
	./acTest -W 2500000 -f 11 -J 4 -6 2 -n 6 4 1
# its third payload at its first payload's slot, below the second's, the dealer in the subsets of the first three by the hold:
# refused the same way
	./acTest -W 2500000 -f 12 -6 3 -n 6 4 1
# a salted dealer whose accomplice forwards its part to one seat alone: one outcome at every seat
	./acTest -W 2857142 -f 5 -a -n 4 7 2
# and seat 0's memory (a correct seat's, -O w) refusing its search's key table growth over the salted dealer's keys
	./acTest -W 2857142 -f 5 -a -O m:10:12 -O w:0 -n 4 7 2
# a dealer whose shares are bad but the last T, at thirteen seats, where its search's try budget may be spent:
# seats 0..t-1 hold their own INITIALs to their folds of positions 1 and 2, so the dealer is in those subsets
	./acTest -W 2500000 -f 5 -6 2 -n 2 13 4
# a dealer's shard not a codeword: its proof verifies, only the re-encode at threshold tells, no message
	./acTest -W 2500000 -f 1 -n 6 4 1
# and at a message length whose flipped high bits make the bad subset's decode the shorter, so a good one grows the try
	./acTest -W 2500000 -f 1 -u 300 -n 6 4 1
# a dealer's share a bit off: no message, its commitment inconsistent
	./acTest -W 2500000 -f 2 -n 6 4 1
# a dealer's leaves bound to each other's points: its units refused at receive, at the sssMk leaf
	./acTest -W 2500000 -f 3 -n 6 4 1
# a dealer's padding byte flipped after the parity: the re-encode differs, no message
	./acTest -W 2500000 -f 6 -n 6 4 1
# a dealer's shard of one leaf and share of another: T good shares need not be T good shards, no message
	./acTest -W 2500000 -f 9 -n 6 4 1
# a two-faced dealer: its apex in a rotation's shape refused at seat 0, the message from the legs
	./acTest -W 2500000 -f 7 -n 3 4 1
# a split dealer: its apex signed by its successor refused at seat 0, the message from the legs
	./acTest -W 2500000 -f 8 -n 3 4 1
# a dealer signing one apex at two slots: the second refused at seat 0, the message from the legs
	./acTest -W 2500000 -f 10 -n 3 4 1
# a dealer with two values for one position: the second's sign part held at seat 1 ahead of any INITIAL and the
# first's replacing it; seat 0, holding the second's INITIAL, echoes nothing, and once the first is accepted holds its unit and exchanges it
	./acTest -W 2500000 -f 13 -n 6 4 1
# and seat t sent nothing past the second value's sign part: it holds that part at its own leaf through the search,
# the record and the reports, never replaced, its message the others' parts'
	./acTest -W 2500000 -f 13:h -n 6 6 1
# and every member's data parts to seat t held at position 2 until it leaves: each kept, their units landing at the
# kept assembly copy the record again, which meets the dealer's sign part under the second apex
	./acTest -W 2500000 -f 13:h -n 6 -O E:-:1:-:b:d:-:2:l:c 6 1
# and sent the second value's whole unit, sign and data parts, then nothing: holding that unit, it opens its SUBSET
# legs under the first value the others carried it to, and leads none for the dealer
	./acTest -W 2500000 -f 13:w -n 6 6 1
# and the dealer's exchanged data parts to seat t held at position 2 until it leaves, the dealer kept with the second's
# unit, while seat 2, lacking member 3's sign part there until seat t keeps the position, stays at it: its rows meet
# seat t's record, whose recover legs and their count pass the member held under another apex
	./acTest -W 2500000 -f 13:w -n 6 -O E:-:1:l:b:d:5:2:l:k -O E:-:2:-:b:s:3:2:k@1 6 1
# and member 3's sign parts to seat t held at position 2 until the dealer's own recover leg opens there: that leg's
# parts meet the second's unit at the framer's question, and its sign part replaces the second's
	./acTest -W 2500000 -f 13:w -n 6 -O E:-:1:-:b:s:3:2:o5:x 6 1
# and its first value's INITIALs to seat t dropped four ticks: that value's unit lands where seat t holds the second's sign
# part and no (initial, v), a second apex refused at once
	./acTest -W 2500000 -f 13:i -n 6 4 1
# a dealer signing one header under both its keys at one slot: the successor's value refused at seat 0, past its
# signature, as not the value accepted, the message from the legs
	./acTest -W 2500000 -f 14 -n 3 4 1
# a dealer signing its payload's apex at slot 0 too, dealt to seat 0 in the payload's shape with no INITIAL: refused
# at seat 0 by its slot, ahead of every root, the message from the legs
	./acTest -W 2500000 -f 15 -n 3 4 1
# a dealer that never rotates, its own value's INITIAL to each seat two positions on withheld until that seat is
# there, then sent as its sign part of position 2: no successor's root to try it under, refused at its high water
# ahead of the signature, at either fault
	./acTest -W 2500000 -f 7 -b 524288 -n 3 4 1
	./acTest -W 2500000 -f 15 -b 524288 -n 3 4 1
# the same fault at seat 5 beside the dealer, seat 6: its exchange legs replayed, the INITIAL of an
# earlier position and its sign part, and seat 0 held from the dealer's value at positions 4 and 5
# until seat 1 folds the next: seat 0 opens the dealer's leg under the old value and refuses the part
# at the high water as an exchange unit
	./acTest -W 2857142 -s 3 -f 7 -b 524288 -2 -n 5 -O E:-:0:d:-:-:6:4:f@1/5 -O E:-:0:d:-:-:6:5:f@1/6 7 2
# a dealer signing slot 0 again, a second rotation of its first context under another successor: refused at the
# slot rule, and past the fold of its next payload, where the slot rule holds no longer, from the book
	./acTest -W 2500000 -f 16 -A 64 -n 4 4 1
# its rotation presented again in its first payload's place, the same successor at slot 0: the value at its high
# water presented again, folded as its member at every seat
	./acTest -W 2500000 -f 17 -n 6 4 1
# its first payload dispersed with its message let go, the empty message, which an honest seat says as a noop: delivered
# as that, and with the others paused (-Z) so it is seat 0's first search, seat 0's memory (-O w) refusing its re-encode
	./acTest -W 2500000 -f 18 -Z 0:100 -O m:10:15 -O w:0 -n 4 4 1
# the end called by t seats alone: no end
	./acTest -W 2500000 -E 1 -n 2 4 1
# the end called at a different link by every seat: one end, one final hash
	./acTest -W 2500000 -e 1 -n 2 4 1
# the same, seat 0's own sign part of its end noop at position 3 and member 1's data parts held from seat 2 until that position leaves: seat 2 folds the noop from the exchange, records no part of it and keeps the assembly, so the late parts land past the record and its copy adds the noop carrying the end
	./acTest -W 2500000 -e 1 -n 2 -O E:0:2:d:b:s:0:3:l -O E:-:2:-:b:d:1:3:l:c 4 1
# the caller's error: seat 3's first message asked answered one byte past the bound, refused once and the noop
# proposed in its place, the message asked again and agreed at the next launch
	./acTest -W 2500000 -u 200:1 -n 3 4 1
# the end called inside seat 3's first ask, then a message given: the seat lets it go and proposes the noop
# carrying the end in its place, so nothing it signs from the call is unmarked
	./acTest -W 2500000 -e 1:p -n 2 4 1
# a seat cut once its value of the ending link is out until the others have let go of that link, its value in the
# subset: it learns the link from their records
	./acTest -W 2500000 -y e -x 40 -7 -n 2 4 1
# a seat dead for a whole chain, back in the next, dealt afresh from its final hash
	./acTest -W 2500000 -x 999 -c 300 -n 2 -R 4 1
# the network's copies of every datagram: refused unread, an HMAC for what was said and none for the copies
	./acTest -W 2500000 -J 4 -n 4 4 1
# the network's recording of older traffic played back, under names live and retained: no HMAC and no recover leg for it
	./acTest -W 2500000 -I 2 -n 12 -A 22 4 1
# the same on a chain idling at a folded head, where nothing names past it and only a seat's own HOLDING says it is owed nothing
	./acTest -W 2500000 -I 2 -i -Z 40:300 -n 8 -A 22 4 1
# a returner under a recording of recover legs' INITIALs, which no tag refuses: the copies hold no position past its fold and let-go, so it ends
	./acTest -W 2500000 -I 64 -h -x 120 -7 -n 8 -A 22 4 1
# a returner whose recover descriptions are held off until every holder's leg has met its machine there at its count: the
# machines started again at the position it has not folded, so its HOLDING retires each holder's leg
	./acTest -W 2500000 -x 120 -7 -1 2 -n 12 -A 22 4 1
# and its agreements at their count held from their let-go where another seat's recover leg has a machine: the
# judge's, a recover leg's INITIAL again at its machine at its count at a position folded, the agreement not let go.
# The order is the scenes': seat 1's leg parts held from it until position 1 leaves, its machines of seat 1's legs
# left to their count unanswered, and seat 3's rows naming position 1 held from seat 1 from its legs' start until
# its record's machines are let go, so seat 1 starts them again past them
	./acTest -W 2500000 -x 120 -7 -1 1 -n 12 -A 22 -O L -O E:1:3:r:b:-:-:1:l -O E:3:1:-:-:-:-:1:R3@1,M@1 4 1
# a faulty dealer's consistent wrong bytes reach a seat at threshold under its record, and the rest are never dealt: an abandon on, its last pass, and it launches
	./acTest -W 2500000 -f 4 -N 60 -n 3 -A 22 4 1
# a seat with every word on its own broadcasts heard and nothing to fold on owes no re-send: it says its value again at its abandon, and the others' recover legs carry it
	./acTest -W 2500000 -3 60 -n 14 -A 22 4 1
# a seat that folded with no unit to carry is a returner's second description: it says it alone, with no leg, and again when its first is lost and that seat asks again
	./acTest -W 2500000 -4 100 -n 12 -A 22 4 1
# the same with seat 0 the seat that asks: the first member of the subset the description names, which it skips for the next
	./acTest -W 2500000 -4 100:a -n 12 -A 22 4 1
# that description owed again and waiting while its record is let go: it goes with the record, never read from it freed
	./acTest -W 2500000 -4 100 -0 2 -n 12 -A 22 -u 60000 -M 400000 4 1
# and owed with the chain ended there, every seat calling the end at its first fold, seat 1's descriptions to seat 2
# cut until its last link has left its live window: the description still said past it, before the end run is over
	./acTest -W 2500000 -4 100:e -e 0 -n 1 -A 22 4 1
# a seat that is no member of the last link, every member's own unit of it held from seat 0 and member 5's data parts too, until seat 0 is asked for a description past the end's abandon: its record holds no unit, its assembly is kept, and a row asking for that description after the end run's abandon is refused
	./acTest -W 2500000 -s 3 -e 1 -n 1 -6 6 -A 22 -I 2 -O E:2:0:-:b:-:2:6:z -O E:3:0:-:b:-:3:6:z -O E:4:0:-:b:-:4:6:z -O E:5:0:-:b:-:5:6:z -O E:6:0:-:b:-:6:6:z -O E:-:0:-:b:d:5:6:z 7 2
# a dealer past a position, still re-sending its unit, reaches a seat whose machines of it are gone: the record takes it, and only that brings a seat a member short to T
	./acTest -W 2500000 -5 1 -n 3 -A 60 -u 60000 6 1
# and seat 0 dealt the dealer's INITIAL and sign part, its data part only once back: the record holds the member
# without its shard, and the late shard finds the record lacking it
	./acTest -W 2500000 -5 2 -n 3 -A 60 -u 60000 6 1
# a seat holding the gate's key whose every proof fails: each a counted discard, at the live machines, at the rows held ahead and at a record, one of two faulty seats beside a seat cut until the others let go
	./acTest -W 2857142 -b 128 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's tags of shapes no correct seat sends, each check of the parse in turn: malformed or not its initiator's
	./acTest -W 2500000 -b 256 -P 20 -n 4 4 1
# the same seat's rows of its broadcasts and legs under a value a bit off, and a recover leg no seat asked for: an INITIAL under another value, at the live machines and at a record; and rows of broadcasts their receivers have not begun, one of two faulty seats beside a laggard
	./acTest -W 2857142 -b 1536 -2 -z 22 -n 4 7 2
# and the recover legs it starts toward a seat cut from the agreement, naming members the record does not hold
	./acTest -W 2857142 -b 512 -2 -q 90 -n 6 -A 22 7 2
# the same, every datagram of seat 6's to seat 5 held until seat 5's position 1 leaves its window: seat 5 leads
# recover legs toward seat 6, whose position 1 is still live (-q), so a leg's INITIAL under the value a bit off is
# fed there beside the held unit and the description, and every later copy of the unit meets that leg under it
	./acTest -W 2857142 -b 512 -2 -q 90 -n 6 -A 22 -O E:6:5:-:-:-:-:0:l@5/1 7 2
# the same hold without the cut, and seat 5's recover-leg INITIALs at position 1 held from seat 6 until seat 6's
# position 1 leaves its window: a member's leg's INITIAL under the value a bit off is then refused at seat 6's record,
# which holds the member's own value, also where seat 5's legs reach their count before that position leaves there
	./acTest -W 2857142 -b 512 -2 -n 6 -A 22 -O E:6:5:-:-:-:-:0:l@5/1 -O E:5:6:r:i:-:-:1:l 7 2
# the same seat's first copy of each row under its proof and every later one under a proof that fails: a copy refused wherever it would move what the first opened or held
	./acTest -W 2857142 -b 2048 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's recover legs' data parts and descriptions under a proof that fails, all else under its own: each refused where it would complete what the rest began
	./acTest -W 2857142 -b 4096 -2 -x 60 -7 -n 4 -A 22 7 2
# the same seat's recover legs to the returning seat, each whole there with its INITIAL fed while the description it waits on is
# held back: once held, the legs' copies, but the one that carried it, unproved, each refused where a proved one would feed it
	./acTest -W 2857142 -b 34816 -2 -x 60 -7 -n 4 -A 22 7 2
# its recover leg of X to the returning seat at position 1, where that seat has no high water yet: X's noop of position 2 first in the place of
# the leg's sign part, held, its descriptions there held off until then; then the leg's INITIAL and its own part, which replaces the one held
	./acTest -W 2857142 -b 65536 -2 -x 60 -7 -n 1 -A 22 7 2
# and X's sign parts from every honest carrier held from the returner until it DISCOVERs: its fold searches the exchange
# store for a part under X's value and meets the noop first
	./acTest -W 2857142 -b 65536 -2 -x 60 -7 -n 1 -A 22 -O E:0:6:-:b:s:0:1:D -O E:1:6:-:b:s:0:1:D -O E:2:6:-:b:s:0:1:D -O E:3:6:-:b:s:0:1:D -O E:4:6:-:b:s:0:1:D 7 2
# the same with the Byzantine seat at seat 0, the lowest leaf, its noop of member 1's, and member 1's own sign part held from seat 6 until seat 6 reports member 1: the report's search meets the noop first and goes on to a part under the value
	./acTest -W 2857142 -b 65536 -2 -O b:0 -x 60 -7 -n 1 -A 22 -O E:1:6:-:b:s:1:1:r1 7 2
# a seat that hears no agreement holds every unit and still lacks the description: it is carried
	./acTest -W 2500000 -q 90 -n 6 -A 22 4 1
# a member reaches two seats and misses a third, stops while they go on, and returns: its unit, late, in that seat's record
	./acTest -W 2500000 -r 950 -A 22 -n 10 -j -T '0=0102031012132021233132/3000=010210122021/60000=*' 4 1
# what the framer would refuse from a tag, asked and not obeyed: nothing of it moves a seat
	./acTest -W 2500000 -l -I 2 -n 12 -A 22 4 1
	./acTest -W 2500000 -l -q 90 -n 6 -A 22 4 1

# the long arms, each waiting out patience and abandons many times over on
# the loopback, then ones that pin defects fixed here
check_abandon: acTest
# a seat cut past the others' machines, carried back by their recover legs and DISCOVER
	./acTest -W 2500000 -r 950 -x 90 -7 -n 4 -A 64 4 1
# a seat healed on ingress first, completing on the others' re-sends alone
	./acTest -W 2500000 -r 950 -x 80 -X 100 -n 2 -A 64 4 1
# a seat frozen as a stopped process, with a small host's socket buffer
	./acTest -W 2500000 -r 950 -y 0 -Q 5 -G 42080 -A 22 -n 16 4 1
# the frozen seat at seven seats
	./acTest -W 2857142 -r 3530 -y 0 -Q 6 -G 42080 -n 18 7 1
# a seat recovering across the retention's wrap, at -F 508 as above
	./acTest -W 2500000 -D 10 -x 320 -7 -n 30 -A 152 -M 250000 -F 508 4 1
# a seat cut past the retention itself: partitioned, read from the reports
	./acTest -W 2500000 -r 950 -x 250 -n 18 -A 22 -M 234743 -u 2000 -c 400 4 1
# a seat dead for the whole run at seven seats
	./acTest -W 1428571 -r 2000 -x 999 -A 16 -c 100 -n 2 7 1
# directed links at three seats, t = 0: dark, one-way links, dark again, a pair both ways, then every link
	./acTest -W 2500000 -r 428 -A 281 -n 6 -T '0=/10000=01/20000=0212/30000=/40000=0110/50000=0221/60000=*' 3 0
# directed links at four seats: dark, one-way links, dark again, a pair both ways, then every link
	./acTest -W 2500000 -r 950 -A 127 -n 6 -T '0=/10000=01/20000=0123/30000=/40000=0110/50000=01100221/60000=*' 4 1
# three seats that hear each other, the fourth dark, then hearing and not heard, then heard
	./acTest -W 2500000 -r 950 -A 22 -n 10 -T '0=010210122021/90000=010210122021031323/130000=*' 4 1
# a seat cut past the others' machines over a longer chain
	./acTest -W 2500000 -r 950 -x 90 -7 -n 10 -A 43 4 1
# a member's own shard landing after its position left the live window, at a one-record retention
	./acTest -W 2500000 -u 60000 -U 200 -V -n 6 -A 64 -M 214410 4 1
# a kept position's copy whose room crosses the ring's wrap: seat 3's first record placed at 60000 and the ring
# wrapping after it, position 2's record at the start, so its first copy walks the first record to the wrap and
# steps to the start
	./acTest -W 2500000 -u 30000 -U 600 -V -n 12 -A 64 -M 214410:60000 4 1
# and every allocation of the seat's own refused once, its record's and its kept assembly's among them
	./acTest -W 2500000 -O m -u 60000 -U 200 -V -n 6 -A 64 -M 214410 4 1
# a send in hand of machines started again from the oldest record, the framer full, as a newer copy's room lets that record go
	./acTest -W 2500000 -u 60000 -x 1 -8 -n 4 -A 64 -M 640000 -c 4000 6 1
# and the same framer held between passes too, so a kept position whose every member is reported meets its send
# in hand as it would be let go, and stays, where the order brings the hold between passes; else -8's own outcome
	./acTest -W 2500000 -u 60000 -x 1 -8 -O H -n 4 -A 64 -M 640000 -c 4000 6 1
# and that hold on a send's last message alone, seat 0 beginning no pass while nothing is live and the oldest record's
# kept position stands beside another kept, so that position speaks from the work between passes, where the hold can
# take it: as the newer copy's room lets that record go, the held message alone keeps its position, and the judge
# requires one such
	./acTest -W 2500000 -u 60000 -x 1 -8 -O H:l -n 4 -A 64 -M 640000 -c 4000 6 1
# this seat's memory refusing a member's search, the member kept with the record
	./acTest -W 2500000 -O s:2 -n 6 4 1
# the memory refused at the search's pool, the shard landing late
	./acTest -W 2500000 -u 60000 -U 200 -V -O p:2 -n 6 -A 64 4 1
# and at the longer datagram, the senders done sooner: the last link's rows held ahead carry it
	./acTest -W 2500000 -u 60000 -U 200 -V -O p:2 -n 6 -A 64 -F 4096 4 1
# the end at a seat whose memory refused a member of the last link
	./acTest -W 2500000 -e 1 -O s:2 -n 2 4 1
