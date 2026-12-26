/*
 * agreementChain - the harness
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
 * test/ac.c - the harness: N seats, as threads of one process, each
 * binding one seat of the library (ac.h) over its own UDP socket on the
 * loopback, with the operator in main, who deals the pairwise secrets
 * and the addresses, launches the seats, collects their reports and
 * judges them against each other, every datagram reconciled.  The
 * harness attacks its own seats: the declared network at each seat's
 * send, the cuts, the split and the censor through the library's test
 * hooks on the messages (AC_TEST), the dealer's faults and the
 * laggard's hold inside the seat under the same build.  The library's
 * head comment is the design; this file is what is tested.
 *
 * Build:
 *   make check
 *
 * Usage:
 *   ./acTest -W bps [options] N t
 *
 *   The declared network, applied at each seat's sendto (loss and delay
 *   default 0):
 *     -W bits_per_s  the bandwidth a seat sends, bits/sec on the wire, IP
 *                    and UDP headers counted: required.  UDP has no back
 *                    pressure, so every seat paces its datagrams to it
 *                    (acTestPace's d); a send past it is the network's to
 *                    drop
 *     -D drop        packet drop percent 0..99; with parity to use, the
 *                    judge expects some decode to have used it
 *     -L delayms     max random send delay (ms), uniform 0..delayms,
 *                    applied, and declared as the path's one-way delay
 *                    (delayMs), the most applied;
 *                    delayms:f every datagram delayed delayms exactly,
 *                    a link of that latency, which takes every crossing
 *                    at the declared delay;
 *                    delayms[:f]:n every seat's ingress framer table n
 *                    entries (2..256) in place of -m's, its floor or
 *                    not, so the others' churn evicts a train in
 *                    flight: the judge expects a loss notification, a
 *                    unit's among them, each charged to its sender
 *     -B burstms     mean burst duration (ms), Gilbert-Elliott loss:
 *                    the declared loss shaped into bursts that take
 *                    whole trains, which BPR pays for across ticks and
 *                    the parity has no margin for; declared to the
 *                    seats as the longest, twice the mean, which the
 *                    patience waits out; the judge expects some train
 *                    evicted or some parity used
 *     -K burstdrop   drop percent while in burst state (default 90)
 *
 *   Protocol options.  Four are knobs the test build sets where a
 *   seat derives (acTest.h: -d, -r, -g and -P); a deployment has none
 *   of them.  The parity is the seat's table by class of train
 *   (acParity), from -D, -d, -r and the derived physics, never a knob:
 *     -d shardus     inter-shard pacing delay in microseconds; derived:
 *                    one datagram's wire time under -W
 *     -p port        base UDP port (default 42000)
 *     -r tick[:legs] the retry cadences, ms: BPR has no RTT of its own,
 *                    so the tick is where the physics is declared.
 *                    Derived: a value's broadcast, whose INITIAL is
 *                    said again a tick on: the INITIAL
 *                    with its unit beside it, the sign part and the
 *                    longest data part, to the N - 1 others at the
 *                    declared bandwidth, the ECHO back from each,
 *                    twice the host's answer (-S) and the path's delay
 *                    (-L) at each of its 5 one-way crossings, another
 *                    seat's launch among them, floored at 50; a
 *                    pass that carries more than the tick runs past
 *                    it, and the next tick starts when it ends.  The
 *                    agreements, the value broadcasts and the recover
 *                    legs run at the tick; the exchange legs at legs,
 *                    derived from the declared physics whether the tick
 *                    is given or not: one exchange, every INITIAL,
 *                    unit, ECHO and READY this seat says in its
 *                    exchange legs, twice the host's answer and the
 *                    path's delay five times, a tick at least.  :legs
 *                    pins it, a tick at least
 *     -g patience    patience, in sweeps; derived: 2, one partial sweep
 *                    and one base tick, which holds a feedback cycle,
 *                    and the sweeps the declared loss (-D) and burst
 *                    (-B) retry; the abandon, -A, sits above it, and at
 *                    t > 0 at least one agreement with a member gone
 *     -P phases      phases of three rounds an agreement may run, 1..85;
 *                    derived: 85, the byte.  The coin is each seat's own, so a
 *                    BA whose inputs a scheduler split (the readies of
 *                    one value withheld from k seats past patience)
 *                    ends a phase only when more than (N + t) / 2 of
 *                    the N - t honest coins agree, 2t / sqrt(N - t)
 *                    standard deviations: 1/4 a phase at 4 1, 1/16 at
 *                    7 2, 1/37 at 26 5, 1/15 at 41 5.  The ceiling is
 *                    paid in seats: at 2t / sqrt(N - t) <= 1.5 with
 *                    N + t odd (the coins are a whole count, so an even
 *                    N + t needs one more), N above about 1.8 t^2 + t,
 *                    a split BA outlasts 85 phases under 1e-5 against a
 *                    scheduler that sees every coin
 *     -c ticks       the tick cap, a guard only; default 128 x the
 *                    last call's position (under -E the positions
 *                    kept), plus -o's ticks, plus 4 x the abandon x
 *                    ceil(legs / tick): the last link's exchange legs
 *                    to their abandon and the end's shut after it,
 *                    twice over, in ticks
 *     -n instances   the messages a seat proposes (default 1); at its
 *                    n-th fold each seat calls the end (acEnd), and the
 *                    chain ends at the first link more than t members
 *                    carry it into
 *     -e step        seat i calls the end at its (n + i x step)-th fold
 *                    instead, proposing a message for every position
 *                    before it: every seat calls at a different link;
 *                    step:p and seat N-1 calls it inside its first ask
 *                    instead, then gives a message: the judge expects
 *                    that message let go, never agreed
 *     -E k           seats 0..k-1 alone call the end: at most t of them,
 *                    no end comes, and the harness stops each seat at
 *                    the positions its reports are kept for
 *     -s signings    2^s slots a signing context (default 2: a rotation
 *                    and three payloads)
 *     -i             seat N-1 is idle: it proposes nothing, so every
 *                    position after its rotation launches there on the
 *                    others' rows for it, its noop -- the hash of its
 *                    key alone signed at the next payload slot -- its
 *                    input, a rotation of its a subset left out
 *                    presented again excepted; the judge expects some
 *                    position launched that way there, no more than
 *                    the positions after its first, and none at the
 *                    seats that propose when nothing is lost
 *     -z lagticks    seat N-1 is a laggard: the INITIAL of each new
 *                    proposal of its own is held back this many ticks, so
 *                    the subset closes without it and it proposes the
 *                    same blob again in the next instance, presented
 *                    again and not held, an even one excepted, which it
 *                    lets go, giving the next; the judge expects every
 *                    payload agreed to be the bytes its seat gave when
 *                    asked, and the laggard to deliver, present again
 *                    and let go some; past patience,
 *                    the judge expects some chain report to show it
 *                    entered 0 for seat N-1
 *     -w slowness    seats 0 .. -v's count less one are processors
 *                    this many times slower than the host's: after the
 *                    seat's own work the thread sleeps slowness - 1
 *                    times the processor time it took, so its passes,
 *                    and its every answer, take that much longer, an
 *                    Atom beside a Xeon; nothing is judged of it
 *     -v seats       the slow seats of -w (default 1)
 *     -x cutticks    seat N-1's ingress is cut for this many ticks from
 *                    the go, and its egress too unless -X says
 *                    otherwise: the others fold without it, and on its
 *                    return the rows their ACS seats and legs kept
 *                    re-sending carry it through each position still
 *                    in their live windows, and for the positions behind
 *                    them it DISCOVERs the subset on T descriptions
 *                    alike beside their legs, which their machines for
 *                    each, started again from its record by its own
 *                    rows naming it, carry it, units and all, a
 *                    position a round trip; its two reports then
 *                    equal theirs.  The cut ends at the harness's loop
 *                    once its ticks are run, which drops what the
 *                    socket holds then, and where seat N-1 folded a
 *                    position every other correct seat had let go of
 *                    the machines of before that, the judge expects some
 *                    seat's machines started again from a record and
 *                    some position DISCOVERed at it
 *                    (the lossless reconciliation is off: what the cut
 *                    dropped the framers never counted; the cut must
 *                    outlast the window's filling, and while a seat is
 *                    silent the others fold a position about every
 *                    fourteen ticks at 4 1, spending patience on it at
 *                    every round, so a position leaves the window an
 *                    abandon of exchange sweeps after its fold); cut
 *                    past the retention
 *                    it is beyond recovery and ends at the cap; cut at
 *                    or past the cap it is DEAD for the run,
 *                    which the judge expects: the others complete every
 *                    position without it, each at the rounds run plus
 *                    one, times patience, in ticks, their sweeps
 *                    re-sending it everything they owe until the live
 *                    window lets each position go; the others all
 *                    ended, it ends dead, as capped
 *     -U r           -U's cut, from the go (not with -y), held until
 *                    seat N-1's first position leaves its live window
 *                    to the retention: past the abandon of its exchange
 *                    sweeps
 *     -x rK          the cut held, a state, until every other correct
 *                    seat has made K records, its first still held (and
 *                    under -7 as there): the judge expects every other
 *                    seat holding the first link's record when the cut
 *                    ends, and some record let go at another seat while
 *                    seat N-1 is still behind it, catching up across
 *                    the ring's wrap
 *     -x ticks:l     the cut ends inside the others' live windows: the
 *                    judge expects seat N-1 to fold every position on
 *                    their live machines' re-sends, none behind and no
 *                    recover leg started (-U ticks:l the same).  Not
 *                    with -7, -Y, -Q, -8 or -R
 *     -7             the -x cut holds past its ticks until every other
 *                    seat has let go of the machines of the position
 *                    after the last seat N-1 folded, each to its record:
 *                    no row of that position is live at any seat, the
 *                    loopback queues a datagram at its send, so the
 *                    cut's end drops every one said while it was, and
 *                    seat N-1 folds it on T descriptions alike,
 *                    DISCOVERed, by rule; the others all ending short of
 *                    that is the arm not run.  Not with -Y, -X, -L, or
 *                    -I without -h
 *     -8             seat 0's framer is full while the send in hand is
 *                    a kept assembly's whose record is the retention's
 *                    oldest, another assembly kept beside it, and the
 *                    -x cut holds until seat 0 keeps one.  Seat 0 gets
 *                    no data part of seat 2's value under the third
 *                    position to carry one, so it folds that position
 *                    a member short, keeps its assembly with the
 *                    record and holds its launch; seat 2, a few ticks
 *                    past folding it, is frozen.  Back, seat N-1's rows
 *                    name position 1, which seat 0 retains: its machines
 *                    start again from the record, and their send is
 *                    held.  Seat 2 thaws and the parts pass: the kept
 *                    assembly takes seat 0's own, a newer copy of its
 *                    record goes to the head, and with -M at least the
 *                    four records and short of them and the copy its
 *                    room lets
 *                    position 1's record go under the held send, which
 *                    seat 0 drops.  None dropped is the arm not run.
 *                    N > 4 + t, so seat 2's value has its echoes
 *                    without seats 0 and N-1, and -n at least 3.  Not
 *                    with -Y, -X, -7 or -R
 *     -X egressticks seat N-1's egress alone is cut for this many ticks
 *                    from the go: with -x shorter, the seat heals on
 *                    ingress first and can say nothing; the others' ACS
 *                    seats re-send to it throughout, and it completes a
 *                    position on them alone, as the judge expects (but
 *                    with -Z given twice, the others then carrying none); the
 *                    exchange units it
 *                    assembles from come by the others' legs, re-sent
 *                    from their fold until it says it holds them
 *     -U legticks    seat N-1's ingress of the exchange alone is cut
 *                    for this many ticks from the go: every class 2 row
 *                    dropped unread, the agreement's rows and the dealt
 *                    units delivered, its egress open.  The seat reaches
 *                    SUBSET holding what it was dealt, and what it was
 *                    not dealt reaches it only once the others' legs do
 *     -j             a member's own re-send must land past its
 *                    position's end at some seat, and that seat's record
 *                    must take the unit
 *     -3 ticks       seat N-1 hears only the rows of its own broadcasts
 *                    until this tick, every word it needs to owe nothing
 *                    and nothing to fold on.  With no re-send owed it says
 *                    nothing unless it speaks at its abandon, and with
 *                    nothing from it no seat past that position starts
 *                    the recover legs that carry it
 *     -4 ticks       a seat with no unit to carry still owes its word on
 *                    what it folded.  Under the first position seat 1 is
 *                    dealt no unit and is no member, so it folds with
 *                    nothing to carry; seat 2 hears no agreement before
 *                    this tick and nothing of seat 3's recover legs, so
 *                    only seat 0's recover legs reach it with a description,
 *                    and T > 1 asks a second, which only seat 1 can say;
 *                    seat 1's first is cut at seat 2, so seat 2 asks
 *                    again and seat 1's record says it again
 *     -4 ticks:e     and every one of seat 1's to seat 2 cut until
 *                    the tick seat 1's trace says its last link left
 *                    its live window in is over (with -e): the
 *                    description owed past it
 *     -4 ticks:a     as -4, seat 0 the seat that asks in place of seat 2,
 *                    so seat 2's recover legs alone reach it: the asker
 *                    the first member of the subset seat 1's description
 *                    names
 *     -0 count       with -4: past this many said, seat 1's descriptions
 *                    alone wait, owed, until a record is let go under one
 *                    (a small -M, a large -u): the owed description goes
 *                    with it, so once the wait lifts seat 1 says none
 *                    more, none read from a freed record
 *     -5 1           a dealer past a position, its unit late at a seat whose
 *                    machines of it are gone.  Seat 0 is dealt nothing by
 *                    seat N-1 until it is back, and under the first position
 *                    with a data part has seat N-1's only from seats 2 and
 *                    3, so at T = 2 it reports, leaves the position and lets
 *                    it go; seat 1 has them only from seats 2 and 0, so it
 *                    stays a member short.  Seat N-1 hears nothing of seat 0
 *                    on its own broadcasts, so its re-send goes on; a few
 *                    ticks past folding that position, the next one named,
 *                    it is frozen until seat 0 retains it, has answered seat
 *                    1's rows from what it holds and let those machines go on
 *                    seat 1's word that it was owed nothing more.  Back, its
 *                    re-send is all of its unit that can reach seat 0, and
 *                    only that unit, carried on, brings seat 1 to T.  The
 *                    member needs its echoes without the two, and T = 2: 6 1
 *     -5 2           as -5 1, seat 0 dealt seat N-1's INITIAL and sign
 *                    part and none of its data part until it is back:
 *                    its record holds the member without its shard, and
 *                    the late one finds the record lacking it
 *     -N ticks       with -f 4, parts a faulty dealer never deals: under
 *                    the first position carrying one, seat 0 gets seat
 *                    N-1's data part from it never and from the others
 *                    only from this tick, past that position's leaving.
 *                    It reaches threshold under its record, no subset
 *                    reproduces the hash and the rest of the parts never
 *                    come; its launch waits on its report
 *     -o ticks|w     a unit held back the one a returner needs.  Under the
 *                    first position seat N-1's value carries a data part,
 *                    seats 0 and 1 are given a data part of that value
 *                    only from seat 2, and seat 1 from seat 0 too, and
 *                    seat 0 from seat N-1 past this tick, or under w
 *                    once seat 0's trace says seat 1's word that it is
 *                    owed nothing is held with that position's record
 *                    (a state, the test build's line for its word, not
 *                    for a record holding nothing to carry to it).  Both stay a
 *                    member short at the launch gate.  Seat 1's HOLDING
 *                    on seat 0's recover legs says it is owed nothing
 *                    there, until seat N-1's unit lands at seat 0: the
 *                    judge expects that word to lapse, and only that
 *                    unit, carried on, brings seat 1 to T = 2.  The
 *                    member needs its echoes without the two, and T = 2: 6 1.
 *                    With -b 2048 -2 its echoes without the Byzantine
 *                    seat's too: 8 1.  That seat's recover legs toward
 *                    the two, its parts of the member withheld there,
 *                    run to their count with the member kept short, and
 *                    its INITIAL again is a later copy, unproved: refused
 *                    where a proved one would start the leg again, and
 *                    the judge expects it
 *     -q agrticks    seat N-1's ingress of the agreement alone is cut
 *                    for this many ticks from the go: every class 0 row
 *                    dropped unread, the dealt units and the others'
 *                    legs delivered, its egress open.  It says HOLDING
 *                    on every exchange leg and decides nothing, so what
 *                    it lacks is the description, which the exchange
 *                    never carried: the others' recover legs must still
 *                    run toward it, and the judge expects it to DISCOVER
 *     -O m           seat N-1's (or -O w's seat's) memory refuses each allocation of its own,
 *                    and each library call it takes the failure of as its
 *                    memory's (the libraries allocate only through the
 *                    suite's allocator it supplies them, the framer
 *                    through its realloc, its Put refused), once the seat
 *                    has gone, the first time it is reached (AC_MEM_*,
 *                    acTest.h): each path's recovery runs, its
 *                    counters are that seat's alone, and the chain and every
 *                    message are judged as at the others
 *     -O m:p:k       as -O m at site k of path p alone (AC_MEM_*): every
 *                    other site is never refused, so a site behind
 *                    another in one test is reached; m:p:k:r, and
 *                    refused again at its next r reaches
 *     -O w:s         -O m's refusals at seat s, not N-1: below N-1 a
 *                    correct seat's memory beside -f's dealer
 *     -O b:s         with -2, the Byzantine seat is s, below N-1, not
 *                    N-2: at s 0 its parts lie at the lowest leaf of
 *                    every other member's exchange store; not with -o,
 *                    -5, -4, -0, -8, -6 or -S, which act on seats of
 *                    their own; with -b 65536, s 0 alone, and with its
 *                    scenes its judge expects the reports' search past
 *                    the noop, at the lowest leaf (with scenes and no
 *                    -O b, the fold's search)
 *     -O H           with -8: its hold taken between passes too, the
 *                    kept assembly's send whether or not it has more
 *                    recipients, and no pass while it holds
 *     -O L           seat N-1's agreements at their count held from
 *                    their let-go until a recover leg's INITIAL meets
 *                    its machine of the leg at its count, at a position
 *                    folded there whose agreement is so held: the order
 *                    of an arrival between a pass's last sweep and the
 *                    work after it, the let-go's; the judge expects one
 *     -O F:s:m:k     seat s's framer full for the first k of every m
 *                    turns of its loop (each a work call and an input
 *                    or none), as a burst on its uplink leaves it: the
 *                    talk's message held, not put, its send in hand
 *                    across calls while arrivals go on; 0 < k < m <=
 *                    1000000, not with -8; the judge expects some Put
 *                    so not asked
 *     -O E:F:T:C:K:V:X:P:[S,]e[m][@s[/q]][:p[m]]
 *                    a scene: every datagram seat F sends seat T that
 *                    carries a fragment of class C (a ACS, d DIST, l
 *                    LEG, r RCV), kind K (i, e, r, b BESIDE), part V
 *                    (s sign, d data, n description; with b alone) of
 *                    member X at position P (by the sender's names, 0
 *                    any), - for any in F, C, K, V and X, is held whole
 *                    at the sender, as the network holds what it
 *                    chooses, until T's own trace says e at P (seat s's
 *                    at q, @s/q: what T must not hear cannot release
 *                    itself), then fed to T as it reads its socket, the
 *                    bytes as framed: u X under threshold at the
 *                    window's end, d X's description held, a X's value
 *                    accepted, r X's message reported, D a DISCOVER, f
 *                    a fold, k an assembly kept, l a position leaving
 *                    the window, c its record copied again into a newer
 *                    copy, o a leg of X's initiated by X opened here, x
 *                    a sign part replacing one under another apex, R a
 *                    row of m's naming a retained position here, M a
 *                    record's machines let go, z a description asked
 *                    past the end's abandon (the test build's line
 *                    alone); a number m after the letter names its
 *                    member, if not X.  With S, the start, said as e is:
 *                    nothing is held before its line, and its release
 *                    armed only past it, so a scene opens past an event.
 *                    A hold, not a drop: what BPR sends once arrives all
 *                    the same.  Every scene that takes a datagram holds
 *                    it, so scenes to one receiver whose messages share a
 *                    datagram wait for each other; and fed, it meets no
 *                    declared network again, but a cut: fed while one
 *                    holds, it is cut, and a cut's end drains the socket
 *                    alone.  Not with -R.  Up to eight.
 *                    The judge expects some held (with S, the start
 *                    said and a window that may pass empty), the
 *                    release, some of what it held fed, and with p, p
 *                    said after it at the
 *                    position e named, before that position leaves the
 *                    window (after an l, at all)
 *     -O c:s         the seats' clock (the caller's microseconds) wraps
 *                    s seconds after the start, as ac.h allows; c:Nt N
 *                    ticks of the run's tick (derived, or -r's) after
 *                    it.  With a cut of seat N-1 the
 *                    judge expects the wrap across its return, past
 *                    the cut's end and before its last fold
 *     -O q:n         every seat's hand-back queue starts at n entries,
 *                    not 64 N, so its growth runs
 *     -O k:n         every seat's kept table first grows to n entries,
 *                    not 8, so its later growth runs
 *     -O n:c...      the arm's scene needs each count named by a letter
 *                    nonzero, else "did not run": k the kept table
 *                    grown at a leaving; w seat N-1's copy's room walk
 *                    past the retention's end; g a description
 *                    owed when its record was let go; a a data part
 *                    refused beside a rotation's or noop's sign part;
 *                    s a value broadcast's data part where one of
 *                    another length is held (X's recover leg of its
 *                    own value too); x an exchange's so; y an
 *                    exchange's of that length, other bytes; h a
 *                    send in hand dropped at its agreement's let-go;
 *                    p what the others' passes between two ticks said again to
 *                    seat N-1, none where a tenth as much went to one
 *                    another; b the newest record's description owed a
 *                    seat that had not named it; f a recover leg's unit
 *                    not said, the returner past it; d a description
 *                    held already said again, T seats' held under its
 *                    name, the reason a seat launched; u an exchange
 *                    leg's unit seat N-1 did not say again to a seat past
 *                    it; v its own value's so, the subset having left
 *                    it out; c its first saying of an exchange leg's to a
 *                    seat past it; o its own
 *                    value, the subset holding it, said again to one
 *     -O h:k         seat N-1's huffman streams given too little room,
 *                    as huf.h's contract allows: every distribution's
 *                    first room a byte, so the encode is made again in
 *                    the room it asks; its k-th proposal's none, so
 *                    that message is refused as too long and asked
 *                    again: the judge expects one refused and its
 *                    messages agreed
 *     -O J           the network plays back a position let go: of T
 *                    seats, the first description each says seat N-1
 *                    past its return comes under one name nobody mints,
 *                    with -Z twice and a cut.  The judge expects T, and
 *                    of positions past the newest one, no more and no
 *                    fewer, folded inside the pause: the fold of the one they launch is
 *                    seat N-1's own agreement's, and no reason again
 *     -O Y           past seat N-1's return each seat's description to
 *                    it under a name said already fails its proof, with
 *                    -Z twice and a cut.  The judge expects one refused
 *                    where T seats' were held under its name, and seat
 *                    N-1 short of the newest position to the pause's end:
 *                    no unproved word is a reason to launch
 *     -O Q           seat N-1 quiets itself (acQuiet) inside its trace
 *                    callback, at a leg of its own (X = S = N-1: its
 *                    value broadcast's, or a recover leg it leads)
 *                    abandoned at its count, so the pass goes on quiet
 *     -O Q:e         as -O Q, the quiet left to its egress hook, taken
 *                    inside the next send, so the put after it meets it
 *     -O Q:k         seat N-1 quiets itself inside its k-th ask (propose),
 *                    and answers it: with -O m:6:0 the launch's
 *                    distribution is refused after, so the launch taken
 *                    again meets the quiet.  Each Q form: the judge
 *                    requires the quiet taken while the seat runs, and
 *                    excuses its reports from the first position it had
 *                    not reported then; what the quiet reaches in the
 *                    library is coverage's to read, not the judge's
 *     -O i           each of the seat's making refused (AC_MEM_MAKE), one
 *                    at a time, before the run: acTestInit returns no
 *                    seat at each, then one with none refused; and seat
 *                    N-1's go refused at each framer (AC_MEM_GO), the
 *                    seat going on the third call, the run judged as any
 *     -O at:m        seat N-1's memory refuses its search of member m's
 *                    message, at = s at the search's buffers or p at
 *                    the pool's, until the position's end keeps m with
 *                    the record: the search owed past the end, the
 *                    next launch held on it, and m's message reported
 *                    here as at every other seat; S at the search's
 *                    buffers past the keeping too: the seat holds m
 *                    kept and unreported, launches nothing past it, and
 *                    is capped at the stop, expected (stranded), its
 *                    counters there saying so (keptNow)
 *     -S ms          the host's answer a sizing measured with no round
 *                    trip (an sz file's -S): declared to the seats as the
 *                    slowest honest host's answer (hostMs) and never
 *                    applied, so the arm runs at the deployment acSize
 *                    said this host carries; the last -S stands, so
 *                    -S 0 after it declares none
 *     -S k:m         seats 0..k-1 receive no READY of seat N-1's value
 *                    for m ticks from the go, longer than patience, and
 *                    that value's BA rows do not cross between seats
 *                    0..k-1 and the rest for those ticks: the
 *                    scheduler's split of one BA's inputs, k zeros
 *                    against N - k ones, each group's sample its own
 *                    until the rows cross into a tie, which the coins
 *                    alone decide: 2:6 at 4 1 stops every seat at the
 *                    ceiling in every run at -P 1, in three runs of
 *                    eight at -P 2 (the 2-2 coin tie, 6 of 16), and in
 *                    none at the default; where each group is short of
 *                    the N - t a decision needs (t < k < N - t), the
 *                    judge expects some seat's decision in some
 *                    agreement past round 3, the first phase in doubt
 *     -C 1           seat 0 sends seat N-1 no (initial, v) of its own
 *                    and no unit, ever, and runs as a correct seat
 *                    otherwise.  Seat N-1 is carried to the accept by
 *                    the others' readies and holds seat 0's unit only
 *                    from their legs, which re-send it until it says it
 *                    holds it: with -U it holds it when the cut heals
 *     -C 2           as -C 1, and seat 2 sends seat N-1 no exchange part
 *                    of seat 0's unit: seat N-1 holds one, below T = 2,
 *                    keeps the member, and seat 0's recover leg of its
 *                    own value brings the unit to the record's copy
 *     -6 positions   seats 0..t-1 send no INITIAL of their own under
 *                    positions 1..this, on every class but the
 *                    agreement's rows, until each has
 *                    folded that position, and run as correct seats
 *                    otherwise.  No correct seat echoes an INITIAL it
 *                    never got, so none inputs 1 to a held seat's BA,
 *                    none of those decides 1, and the subset is the
 *                    N - t seats not held, seat N-1 among them, in
 *                    whatever order the rest arrive.  With -f the
 *                    dealer's payload is in those subsets, as the judge
 *                    requires of every fault but -f 3's: by the hold,
 *                    not by the order the seats' INITIALs land in
 *     -y tick       the cut (-x, -X, -U) begins at this tick instead
 *                    of the go, and runs its length from there; e for
 *                    the tick at which the framer holds seat N-1's own
 *                    value of the ending link for every other seat: a
 *                    state, where a tick is a count each host's load
 *                    stretches; pP for the tick at which seat N-1 sends
 *                    an INITIAL of its own value under position P, P
 *                    in flight: the judge expects every seat to fold P
 *                    after the cut began
 *     -T links       the Internet's directed links over time, N <= 10:
 *                    phases split by '/', each ms=pairs, the ms since
 *                    each seat's own go the phase begins at (or every
 *                    phase's Nt, N ticks of the run's tick, derived or
 *                    -r's) and the
 *                    links it carries, a digit pair ab the link from
 *                    seat a to seat b, '*' every link, none a dark
 *                    network: a seat's message to a seat its link to
 *                    does not carry is dropped at its egress, unseen
 *                    by the seat, and -D, -L and -B apply to what is
 *                    carried.  Seats are never told: each sends from
 *                    its machines and keeps what arrives, and the
 *                    judge reads only the reports.  The stop prints
 *                    one seat at a time what it put in each phase,
 *                    by kind and destination, carried, dropped and
 *                    from a record, and what it got, by kind and
 *                    sender.  0=/5000=01 is a
 *                    network dark for five seconds, then seat 0 heard
 *                    by seat 1 alone
 *     -G bytes       seat N-1's socket receive buffer, below the
 *                    system's default: a smaller host's (FreeBSD gives a
 *                    UDP socket 42080), whose kernel drops what arrives
 *                    past it while the seat is not reading
 *     -9 sends       seat N-1's socket pushes back every this many
 *                    sends, as a full send buffer does (EAGAIN): the
 *                    send answers 0 and the loop waits for POLLOUT.
 *                    The datagram stays due (ac.h), so the next send
 *                    is the same one; the judge expects that of every
 *                    send any seat's socket pushed back, each seat's
 *                    count of refused sends to be its socket's, and
 *                    here some push back
 *     -1 lift       with -x and -7, seat N-1's ingress drops every
 *                    recover leg's description unread until an
 *                    initiator's INITIAL meets its machine of the leg
 *                    at its count, at a live position, lift 1 the
 *                    first, 2 one from every seat whose description
 *                    was dropped: without the
 *                    description no HOLDING is said, so the others'
 *                    legs and its machines of them run to their count,
 *                    and the next row of its naming the position starts
 *                    the legs again.  The judge expects that INITIAL,
 *                    and at a position unfolded there, or its agreement
 *                    not let go, its machine started again, so that its
 *                    HOLDING retires S's leg; it prints the recover
 *                    legs' traffic toward the seat and from it before
 *                    and after the drop lifts
 *     -Q positions   seat N-1 is frozen, at its first pass at or after
 *                    the tick -y names, until every other seat has let
 *                    go of the machines of this many positions past the
 *                    ones it had folded, each to its record, or the
 *                    whole chain has ended:
 *                    its thread calls nothing of the seat and reads
 *                    nothing of its socket, as a process stopped by a
 *                    signal is, its ticks and its sweeps standing still
 *                    and its socket's queue filling and then losing; on
 *                    its return it reads what the kernel kept and
 *                    carries on.  The thaw is an event the harness sees
 *                    in the others' counts, never a time, so the others
 *                    are past it at the thaw whatever the host, and the judge
 *                    expects machines started again from a record, as
 *                    for a cut; a chain too short for that is the arm not
 *                    run, and the judge says so; frozen past the
 *                    retention it is partitioned, as a cut is; the
 *                    others all ending short of the thaw, it ends
 *                    frozen, as capped
 *     -Y             the cut is every seat's, not seat N-1's alone:
 *                    the network dark for its length, every seat's
 *                    machines at every live position waiting it out
 *     -Z from:len    every seat but N-1 proposes nothing from this tick
 *                    (fK: from its own fold of position K, a state)
 *                    for this many ticks (fK: to its own fold of
 *                    position K, a state, from 0 or a fold), and
 *                    proposes again after: the
 *                    chain idles at a folded head, and the judge expects
 *                    some of those seats to propose past the pause.  With -i and a cut
 *                    of seat N-1 inside the pause (-y, -x) outlasting
 *                    the others' live windows, seat N-1 sits at that
 *                    head with nothing pending and its broadcast owed
 *                    to nobody, and misses the next position whole: on
 *                    its return the others' live rows, under names it
 *                    has not minted, are its one reason to launch it,
 *                    and its rows there start the others' machines
 *                    again from their records; the judge expects
 *                    machines started again from a record.  Given
 *                    again, fK:len, a second pause, past the first:
 *                    with -i and the cut begun in the first and ended
 *                    in the second, the chain is idle at both its ends,
 *                    and the judge expects seat N-1 at position K
 *                    before any seat proposes again
 *     -A ticks       the ticks an instance runs before it stops,
 *                    how long the deployment holds its memory: its
 *                    abandon, paid out of t, at t > 0 at least one
 *                    agreement with a member gone, every patience run
 *                    out in full (acDerive).  A deployment measures its own (the
 *                    README); the default here is a stand-in, twice
 *                    that least, which a loaded run can outlast, as
 *                    the longest agreement printed beside it shows
 *     -M bytes       a seat's retention (default 16 MiB): the records
 *                    of the positions behind its live window, the
 *                    newest over the oldest, at least the longest a
 *                    position can leave (recMax, printed; r for it,
 *                    one record of the longest, k/dr for k/d of them,
 *                    at least one: a ring in records of the run's own
 *                    sizing); declared,
 *                    the judge expects some record let go.
 *                    bytes:start places seat N-1's first record at
 *                    start, the retention wrapping right after it, as a
 *                    record too long for the room past a shorter one
 *                    leaves it, so its next record is the retention's
 *                    start; the judge expects its first copy's room
 *                    walk to step to the start where the step decides,
 *                    once (not with -R); bytes:ek places it to end k
 *                    bytes short of the retention's end and leaves the
 *                    ring to wrap past it as it would: with k under a
 *                    record's header no wrap marker fits there, and
 *                    the head, the tail and the floor's walk each step
 *                    past that end to the start
 *     -u bytes       each seat's blob (default 200; 0 is a message), a
 *                    text the compression halves; bytesr bytes nothing
 *                    compresses, so a blob near the bound fills every
 *                    part to the framer's longest message;
 *                    bytes:k seat N-1's k-th message asked answered one
 *                    byte past the bound, the caller's error: the judge
 *                    expects it refused there once, the noop in its place
 *     -F bytes       the datagram (default 1232, IPv6's least MTU less
 *                    its headers; 508 where a long is 32 bits)
 *     -m entries     every seat's ingress framer table (igrTable), at
 *                    least the floor derive refuses below, one
 *                    position's exchange at a seat and every message
 *                    each other seat's egress holds; 0 for the floor,
 *                    the default.  -L's :n stands in its place, below
 *                    the floor too
 *     -H sign[:commit] the sign role: rmd128 (default), sha256, sha3256
 *                    or sha3512, whose sign part a high declared loss's
 *                    longest message refuses; and the commit role, any
 *                    of the four (sha256 the default)
 *     -k hash        the kdf and message-MAC role: sha256 (default),
 *                    rmd128, rmd160, sha3256 or sha3512
 *     -f 13:h        as -f 13, and the dealer sends seat t nothing of
 *                    that position past the second value's sign part:
 *                    seat t holds that part at its own leaf to its
 *                    record and reports, never replaced (6 1 or more:
 *                    the first value's echoes then reach its READY)
 *     -f 13:i        as -f 13, the first value's INITIALs to seat t
 *                    dropped four ticks: its unit lands as a second apex with
 *                    no (initial, v) held, refused at once
 *     -f 13:w        as -f 13:h, the second value's data part after its
 *                    sign part: its unit whole at seat t, which then
 *                    takes the first value from the others
 *     -f 13:o        as -f 13, the second value signed at the first's
 *                    slot: two values at one offset, which a sign-hash
 *                    collision would also give, and no weaker hash is
 *                    needed to deal them; the agreement keeps one
 *     -f fault       seat N-1 commits a fault in every payload it deals
 *                    and otherwise runs as a correct seat: 1 a shard
 *                    flipped before the tree (a non-codeword), 2 a
 *                    share flipped before the tree (off the
 *                    polynomial), 3 the sssMk tree built under points 0
 *                    and 1 swapped (a non-derived geometry: refused at
 *                    receive at the two mis-bound leaves, whose seats do
 *                    not echo the dealer's initial; where the rest still
 *                    accept it, 7 2, the others' readies carry those two
 *                    seats to the same accept and the legs bring them
 *                    the header and the parts; at 4 1 the dealer's
 *                    payload falls out of every subset); 1, 2, 3, 5, 6
 *                    and 9 reproduce the hash where T good parts are in
 *                    hand and the commitment, inconsistent, gives no
 *                    message anywhere; 4 a ciphertext byte
 *                    flipped before both codes (a consistent codeword
 *                    of the wrong bytes: no subset reproduces the
 *                    signed hash, no message anywhere); 5 every share
 *                    but the last T flipped before the tree, one at
 *                    T = R (salted: the good subset is the last in
 *                    whack-a-mole order, past more K candidates than R,
 *                    searched past where R > T; at thirteen seats the
 *                    candidates outrun the try budget, and a seat that
 *                    spends it reports no message, budget spent); 6 a padding byte of
 *                    the last data shard flipped after the parity and
 *                    before the tree (the hash sees the message and
 *                    nothing of the padding, so every subset reproduces
 *                    it, and only a re-encode from the message's own
 *                    canonical stream names the leaf); 7 two-faced: in place of its
 *                    rotation at instance 1 it deals a payload, and
 *                    signs that payload's apex at slot 0 too, dealing
 *                    it to seat 0 in a rotation's shape, the apex's
 *                    first key width, zeros past it, where the
 *                    successor key rides (a rotation's value is
 *                    the hash of the signing key and the key it
 *                    carries, so the carried apex recomputes to
 *                    another value, under which that part's signature
 *                    does not extract, and seat 0 refuses it;
 *                    the others' readies carry seat 0 to the accept and
 *                    the legs bring it the message; every seat folds
 *                    the apex as the payload it is; the dealer's slot
 *                    0 is spent and it never rotates, so -n stays
 *                    below 2^s, its switch); 8 split: its rotation
 *                    folded everywhere, it signs its second payload's
 *                    apex, hashed under its current key, a second time
 *                    with the installed successor and deals that copy
 *                    to seat 0 in the payload's shape (the value
 *                    commits the key: under the current key the
 *                    signature extracts to the successor, under the
 *                    successor the recomputed value is another, so
 *                    seat 0 refuses it and is carried to the accept and
 *                    the message as under 7, and every seat's fold
 *                    promotes nobody; needs -s 2 and -n 3, below the
 *                    switch, which would sign the spent slot again);
 *                    9 a shard of leaf 0 and a share of leaf 1 flipped
 *                    before the trees: under loss a seat may hold T good
 *                    shares beside the bad one while its T shards still
 *                    include the bad one, and the message must come
 *                    when the pool fills, by the end's relaxed pass over
 *                    every subset; 10 one apex signed at a second slot
 *                    too, that copy dealt to seat 0 and refused there,
 *                    the message from the legs as under 7; 11 its second
 *                    payload signed at its first payload's slot: -6 2
 *                    puts the dealer in the subsets of positions 1..2 by
 *                    rule, so every correct seat's high water stands at
 *                    slot 1, and the second is refused at it at every
 *                    seat and is in no subset; 12 its third payload
 *                    signed at its first payload's slot, below the
 *                    second's: -6 3 puts the dealer in the subsets of
 *                    positions 1..3 by rule, so every correct seat's
 *                    high water stands at slot 2, and the third is
 *                    refused below it at every seat and is in no subset;
 *                    under both the payload's INITIAL is kept from seat 0
 *                    and its unit is not, so seat 0, with no value to
 *                    place the part under one root, refuses it past a
 *                    signature, the others unverified; 13 two values
 *                    for its first payload's position: a second, the
 *                    blob's first byte flipped, distributed the same way
 *                    and signed at the next slot, its (initial, v) dealt
 *                    to seats 0..t-1 beside the first's unit and its sign
 *                    part to seat t ahead of the first's (initial, v):
 *                    seat t holds that part with nothing to judge it by
 *                    and the first's replaces it; seats 0..t-1, holding
 *                    the second's (initial, v), echo nothing of the
 *                    first's unit, so the dealer deals it again at every
 *                    sweep, the others' readies carry them to the accept,
 *                    and the value accepted alone judges the next copy:
 *                    held, and exchanged on their own legs (needs -s 2,
 *                    t >= 1 and R > T); 14 one header under both keys: its rotation
 *                    folded everywhere, the header of its second payload
 *                    hashed under the installed successor's key at the
 *                    same slot and that value signed by the successor
 *                    there, dealt to seat 0 with its leaf masked under
 *                    that value: the header is the value agreed under the
 *                    current key and the signature extracts to the
 *                    successor, so seat 0 holds the value and never the
 *                    unit, the dealer deals it again at every sweep, and
 *                    past the accept each copy is refused, past its
 *                    signature, as not the value accepted; needs -s 2 and
 *                    -n 3, below the switch, as 8 does; 15 the payload
 *                    at slot 0: as 7, no rotation at instance 1, and the
 *                    payload's apex signed at slot 0 too, that copy dealt
 *                    to seat 0 in the payload's shape and the payload's
 *                    INITIAL kept from seat 0: holding no value and no
 *                    part, seat 0 meets the copy at the slot rule, slot 0
 *                    the rotation's and no payload's, before any root is
 *                    tried, and the message comes from the legs as
 *                    under 7; 16 a second rotation: its rotation folded
 *                    everywhere, in its first payload's place it signs
 *                    slot 0 again over another successor, presented
 *                    once; every seat refuses it at the slot rule, so
 *                    its value broadcast's sweeps go on until its
 *                    agreement is let go, and a copy that reaches a seat
 *                    past the fold of the dealer's next payload meets
 *                    no slot rule there (its high water stands at the
 *                    later position): the book refuses it, the
 *                    successor installed another; needs an abandon past
 *                    the two positions' agreements (-A 64); 17 the same
 *                    rotation presented again: in its first payload's
 *                    place it signs slot 0 again over the successor the
 *                    book installed, the value the seats folded, so the
 *                    high water accepts it as that value presented
 *                    again, and every seat folds it as the dealer's
 *                    member at the high water: one signing agreed twice,
 *                    the dealer's word, the same at every correct seat.
 *                    Instance 1 is every seat's rotation: -n 2 is the
 *                    first run that deals a fault 1..6, 9 or 13, 7 is dealt at
 *                    instance 1, 16 and 17 at instance 2, 8, 11 and 14 at instance 3, 12 at instance 4
 *     -b mask        seat N-1 (N-2 or -O b's under -2) is a Byzantine row sender,
 *                    its tags, and under bits 8..32 its exchange parts,
 *                    rewritten at its egress before they are
 *                    authenticated as its own word, and it runs
 *                    as a correct seat otherwise; its own view stays
 *                    honest, since what it feeds itself never crosses
 *                    the hook.  Bit 1: it says HOLDING of nothing, its
 *                    ECHO and READY bare of every annotation, so every
 *                    other seat re-sends it what it is owed at every
 *                    tick for the live window, which its row of the
 *                    table counts, beside the honest rows' counts: a
 *                    reading, not judged, since any seat's row counts
 *                    the sweeps' rows to it and a judge of the ratio
 *                    would be one of the honest seats' timing.  Bit 2:
 *                    its agreement rows leave under random names, a
 *                    fresh one at every re-send, so each is a new
 *                    message to its own egress framer too, held at
 *                    every other seat under names never minted, the
 *                    abandon's count of each shape and one more and the
 *                    rest not held;
 *                    the judge expects both counts in its row once the
 *                    chain is longer than two (-n
 *                    above 2).  Bit 4: its own value broadcast's
 *                    INITIAL leaves under the genesis, position 1's
 *                    name: while position 1 is live at the others an
 *                    INITIAL under another value, once it is a record
 *                    a row naming a record it has folded past, since
 *                    its agreement rows show it at live positions, so
 *                    it costs each seat a lookup, refused unread; the
 *                    judge expects the first count, and the second in
 *                    its re-sends, once the chain has run past the live
 *                    window, and its value
 *                    in no subset after the first, since nobody holds
 *                    its INITIAL.  Whatever
 *                    it sends, every seat reports the same chain, and
 *                    every fault counted is counted to it: the honest
 *                    seats' rows of faults stay at zero.  Bits 8, 16
 *                    and 32 are hostile bytes from an authenticated
 *                    sender, cryptoMule's hostile arm at the exchange: one
 *                    byte of every exchange sign part it forwards
 *                    flipped, in turn any byte, the first of its
 *                    signature, the count its structure is read from,
 *                    and its first level past the offset's width, its
 *                    size as before, and every other one carrying the
 *                    end its last byte, the end's mark (8), every exchange data part in
 *                    turn whole, a byte flipped and a byte short, so a
 *                    seat holding it meets another (16), every
 *                    exchange unit's part a byte short, its data parts
 *                    in turn a byte short and of no bytes (32);
 *                    the judge expects some part so sent refused at a
 *                    gate, every refusal counted to it, no honest seat's part
 *                    refused, and every message delivered from the
 *                    other legs.  Bit 64: the description beside every
 *                    recover leg it initiates rewritten, in turn the
 *                    bitmap's bits past N set, past every bit and value
 *                    by a byte, a member's bit flipped, a member left
 *                    out with its hash where more than N - t are in,
 *                    and a byte flipped: whole but naming
 *                    another subset: a lie about the subset or a
 *                    member's value; the judge expects
 *                    some refused, every refusal counted to it, and
 *                    every seat the same chain.  Bit 128: every message
 *                    it sends under a proof that fails, past the gate:
 *                    each is a counted discard,
 *                    and the judge expects its value in no subset.  Bit
 *                    256: every fourth message it sends but a unit's
 *                    part leaves under a tag of a shape no correct seat
 *                    sends, each check of the parse in turn -- a member
 *                    past N, an annotation on an INITIAL, an ECHO
 *                    marked as a READY, per class a field out of its
 *                    range, and per class an INITIAL from a seat that
 *                    does not initiate it -- refused ahead of its HMAC;
 *                    the judge expects both counts in its row and none
 *                    in an honest row.  Bit 512: every row it sends of a
 *                    value broadcast, a leg or a recover leg under a
 *                    value a bit off beside the units it holds, and the
 *                    first INITIAL of its own value to a seat at each
 *                    position sent as a recover leg's INITIAL of it to
 *                    that seat under position 1's name, so the own
 *                    INITIAL the seat hears comes after the parts and
 *                    the recover leg is one no row of the seat's asked
 *                    for: an INITIAL under another value than the one
 *                    held at the live value broadcast, the leg, the
 *                    record and a kept record's machines; the judge
 *                    expects the count in its row and its value in no
 *                    subset after the first; with scenes (-O E) and -q,
 *                    a unit's copy at a recover leg fed its INITIAL
 *                    under a value a bit off, and with scenes and no -q,
 *                    such an INITIAL of a recover leg refused at a
 *                    record that holds another value for its X.  Bit
 *                    1024: every fourth ECHO it sends of an agreement,
 *                    and every ECHO of a value broadcast, a row of a
 *                    broadcast of its receiver's own that the receiver
 *                    may not have begun: the agreement's at the round
 *                    ceiling, which no seat makes without its own begun;
 *                    in turn the exchange leg of this seat's value from
 *                    the receiver, which under 512 no seat opens, and
 *                    the receiver's own value broadcast, which a laggard
 *                    (-z) holds; the judge expects rows with no instance
 *                    counted to it.  Bit 2048: of each row it sends a
 *                    seat -- its name, class, kind, agreement, round and
 *                    initiator, whatever it carries -- the first copy
 *                    under its own proof and every later one under a
 *                    proof that fails: a copy is refused wherever it
 *                    would move what the first opened or held, a row
 *                    held ahead given an annotation, a part completing a
 *                    unit, while one that only says again what is held
 *                    passes unproved.  Bit 4096: every data part and
 *                    description of its recover legs under a proof that
 *                    fails, its sign parts, its rows and all else under
 *                    its own, so it keeps its pace and holds records
 *                    when a returner asks: a part refused where it would
 *                    complete what the rest began, a shard past its held
 *                    sign part, a description that checks against the
 *                    receiver's state.  For each the judge expects some
 *                    refused; neither runs with 128. Bit 8192: every
 *                    other sign part of a noop or a rotation it
 *                    forwards, a unit with no data part, sent as a data
 *                    part of one byte or two in turn: refused as a shard
 *                    beside a noop or a rotation where the sign part is
 *                    held, and where it is held ahead of the sign part,
 *                    when that lands, and a second ahead of it refused
 *                    as another; the judge expects some refused, as for
 *                    8, 16 and 32.  Bit 16384: every sixteenth message it
 *                    sends a seat, in turn under the receiver's own
 *                    index as its sender, under a sender past N, and as
 *                    one byte of its payload with no HMAC: refused at
 *                    the gate from the sender it names before a key is
 *                    read, and, passed by the gate, refused as shorter
 *                    than its proof before any sender is read; the judge
 *                    expects both in the seat-wide counts, which name no
 *                    sender. Bit 32768, with 2048: its recover legs to a
 *                    seat at a position on a schedule read from what
 *                    that seat holds of them: the first leg's
 *                    description held back until every other leg there
 *                    is whole, its INITIAL fed and its BESIDE waiting on
 *                    the description, then sent proved; each other leg's
 *                    copies held back until the seat holds it, then sent
 *                    unproved: its INITIAL, its unit and its
 *                    description, each refused where a proved one would
 *                    feed BESIDE, and the judge expects all three.  A
 *                    duplicate INITIAL reaches its leg on the row's one
 *                    reply a tick alone, which a copy landing ahead of
 *                    the description would spend.  While a copy waits on
 *                    the seat, and from its chain's end until a recover
 *                    leg starts, the Byzantine seat takes no tick, its
 *                    egress and arrivals going on, so its legs' counts
 *                    wait on the seat; the seat, from holding the
 *                    description until those copies have met it, takes
 *                    none either, so its legs' counts wait on them.  Bit
 *                    65536 (with -2, -x, -7 and -n 1): a noop of X's
 *                    from position 2 as its legs carry it, signed under
 *                    X's first context, sent on its recover leg of X to
 *                    seat N-1 at position 1 in the place of the leg's
 *                    sign part, where seat N-1 has no high water yet and
 *                    nothing judges it, so it is held; the leg's INITIAL
 *                    once seat N-1 holds it, the rest once the INITIAL
 *                    is fed, and seat N-1's descriptions of position 1
 *                    dropped until then, so nothing gives it X's value
 *                    first: the leg's part under its (initial, v)
 *                    replaces the one held, the count X's, the signer's,
 *                    and the judge expects it; X the member -O E's
 *                    scenes name, where they name one. Bit 262144: every
 *                    other data part of its own value broadcast in turn
 *                    a byte short and a byte flipped, and every other it
 *                    forwards on its exchange legs a byte short, so a
 *                    re-send lands where its unit is held already. Bit
 *                    524288: the first sign part of each X's it sends
 *                    past position 1 kept, X's on its exchange leg, its
 *                    own on its value broadcast, and two positions on, X
 *                    a member of the position before, every other
 *                    INITIAL of each to a seat not X sent as that part,
 *                    the first once that seat is at the position (the
 *                    harness sees it) and those before withheld, its
 *                    offset below X's high water at a seat that has
 *                    folded the position before, and nothing there yet
 *                    for it to be under; with -f 7 or 15, whose dealer
 *                    never rotates, no successor's root to try it under:
 *                    refused at the high water, the count X's, and the
 *                    judge expects one.  With -2, at N-2 beside that
 *                    dealer: its exchange legs alone, every member's,
 *                    each replayed as the INITIAL it sent beside that
 *                    part and then the part, its own parts of the leg
 *                    withheld, so a seat that has not yet accepted the
 *                    dealer's value (the network holds it from that
 *                    seat: -O E) opens the dealer's leg under the old
 *                    one and refuses the part at the high water as an
 *                    exchange unit; an honest member's, which rotates,
 *                    is refused before it. Bit 1048576 (not with
 *                    262144): every other sign part of its own value
 *                    broadcast's noop or rotation sent as a data part of
 *                    a byte or two in turn: held by the network past a
 *                    seat's record of the position (-O E), it meets a
 *                    record that holds its member as a unit with no data
 *                    part, a copy counted and nothing lacking; the judge
 *                    expects one there. Bit 131072: every fourth echo
 *                    padded to two shards, a row's train a receiver's
 *                    framer can lose as a unit's (-L :n), refused as
 *                    malformed where it lands
 *                    Bit 2097152, alone: silent but for its agreement
 *                    rows, and those, once half the run's positions are
 *                    records at a seat, under each of them in turn, the
 *                    oldest first.  Bit 4194304, with -Z twice: its
 *                    descriptions to seat N-1 under one name nobody
 *                    mints
 *     -J copies      the network's copies: every datagram a seat sends
 *                    goes this many times more, outside the bandwidth,
 *                    as a recording played back.  A copy costs a seat
 *                    the gate, the framer and a few lookups, no HMAC:
 *                    the judge expects copies refused, and HMACs run
 *                    no more than the messages said
 *     -l             the framer refuses nothing from a tag, and every
 *                    arrival it would have refused is held to it: proved
 *                    or replied to here, the judge fails.  The judge also
 *                    expects it to have found some
 *     -I copies      the network's recording of older traffic: every
 *                    datagram a seat sends brings this many others of its
 *                    past ones, drawn at random, outside the bandwidth,
 *                    and so does every tick, so an idle chain hears it.
 *                    The live machines are gone for most of them: a copy
 *                    under a retained position costs a lookup, no HMAC and
 *                    no recover leg, a seat's own later word having said
 *                    it needs nothing there: the judge expects copies
 *                    refused, the HMACs that prove no more than the
 *                    messages said,
 *                    and recover legs started no more than sets a pair
 *                    at the few positions a seat stopped at
 *     -I copies:s    and with -C and -U, -A below the cut: seat N-1
 *                    alone lacks a member's sign part at its count, so it
 *                    alone lets a position go unfolded, and the others'
 *                    rows played back to it there are counted stopped:
 *                    the judge expects some at seat N-1, none elsewhere
 *     -h             -I's recording holds only the datagrams carrying a
 *                    recover leg's INITIAL: what no tag can refuse, played
 *                    back until a returner holds no position for it
 *     -2             the Byzantine seat of -b is N-2 (or -O b's), not N-1, so that
 *                    seat N-1's cut (-x) and it make two faulty seats:
 *                    needs t >= 2; or with -o, whose seat N-1 is a
 *                    correct seat, the one
 *     -a             seat N-2 is the dealer's accomplice: with -f 5 at
 *                    7 2 its leaf is one of the T good ones, and it
 *                    sends its exchange parts, on its legs and its
 *                    recover legs, to seat 0 alone, so seat 0 alone
 *                    holds a subset that reproduces the signed hash;
 *                    the judge expects the dealer's message at no
 *                    correct seat.  Needs -f 1..6 or 9 and t >= 2,
 *                    and neither -b nor -C: the dealer and its
 *                    accomplice are the two faulty seats
 *     -t             the state trace: one line per transition of one
 *                    seat, stamped with its tick
 *     -V seed[:jitter]
 *                    the one-thread executor: every seat and the
 *                    operator on this thread, a seat entered again
 *                    where it would wait, so nothing of the run is the
 *                    host's.  The clock is the executor's, every
 *                    seat's alike, moved only to the next event (a
 *                    seat's wait's end, a datagram's arrival, the
 *                    operator's word), no processor time on it; the
 *                    wire is its, a datagram arriving its wire time at
 *                    -W after its sender's clock and up to jitter us
 *                    later (drawn; 0 by default), a link in the order
 *                    put; and every draw -- the seats' keys and coins,
 *                    the genesis, the deal, -D's, -L's and -b's -- the
 *                    seed's.  Of the seats due at one moment one is
 *                    drawn.  The same seed and arguments run the same
 *                    bytes every time, and -O E holds an order
 *                    outright.  Not with -G, -w or -R: a socket's, a
 *                    thread's processor, the wall
 */

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/select.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "rmd128.h"
#include "rmd160.h"
#include "sha256.h"
#include "sha3256.h"
#include "sha3512.h"
#include "huf.h"
#include "bracha87Fig1.h"
#include "halfsiphash.h"
#include "acTest.h"

#define USEC(ts)      ((unsigned long)(ts).tv_sec * 1000000UL + (ts).tv_nsec / 1000)
/* the seats' clock: the monotonic one, shifted under -O c so it wraps
 * mid-run, as ac.h lets the caller's clock do */
#define MONO(ts)      (USEC(ts) + ClockOff)
#define WAIT_MAX      1000
#define BIT_TST(mask, p) ((mask)[(p) >> 3] & (1 << ((p) & 7)))
/* the operator's deal, main's: the pair (i, k) of N x N */
#define MESH(i, k)    (mesh + ((i) * N + (k)) * AC_PSK)

/*------------------------------------------------------------------------*/
/*  Globals (set in main before any pthread_create, or by the judge once  */
/*  the seats have reported; the seats' folds, ends and freeze marks      */
/*  under FoldMu, and each seat's own Link* row)                          */
/*------------------------------------------------------------------------*/

static unsigned int        BasePort     = 42000;
static unsigned int        TickCap;
static unsigned int        BlobLen      = 200;
static int                 BlobRaw;             /* -u bytesr: a blob nothing compresses */
static unsigned int        HufShort;            /* -O h:k: seat N-1's streams given too little room */
static int                 QuietLeg;            /* -O Q: seat N-1 quiet in its trace callback at its own leg's abandon,
                                                 * 2 (-O Q:e) its egress hook's to take */
static unsigned int        QuietAsk;            /* -O Q:k: seat N-1 quiet inside its k-th ask */
static int                 QuietTaken;          /* -O Q: taken, at seat N-1's thread (FoldMu) */
static unsigned int        QuietAt;             /* -O Q: the first position seat N-1 had not reported
                                                 * when it went quiet, 1-based (FoldMu) */
static int                 Quieted;             /* -O Q: seat N-1 capped so, expected */
static unsigned int        LongAt;              /* -u :k: seat N-1's k-th message asked answered
                                                 * one byte past the bound, the caller's error */
static unsigned int        Count        = 1;    /* -n: instances, one message a seat each */
static unsigned int        Step;                /* -e: seat i calls acEnd at its (Count
                                                 * + i * Step)-th fold, proposing a
                                                 * message for every position before it */
static unsigned int        Callers = AC_SEATS;      /* -E: seats 0..Callers-1 alone call acEnd */
static int                 EndInAsk;            /* -e :p: seat N-1 calls acEnd inside its first ask,
                                                 * then gives a message */
static unsigned int        Slots;               /* the positions a seat's reports are kept for: the
                                                 * last call's, then room for the end */
static unsigned int        StopAt;              /* -E: no end to wait for: a seat's end is reported
                                                 * at this many folds, the harness's stop */
#define QUOTA(i)           (Count + (i) * Step) /* seat i's messages, and the
                                                 * fold it calls acEnd at */
static unsigned int        Lag;                 /* -z: seat N-1 holds each new proposal's
                                                 * INITIAL this many ticks */
static unsigned int        LoseOnce;            /* -z l: seat N-1's value lost once */
static unsigned int        Slow;                /* -w: seats 0..SlowSeats-1
                                                 * this many times slower */
static unsigned int        SlowSeats    = 1;    /* -v */
static unsigned int        SplitK;              /* -S k:m: seats 0..k-1 receive no READY of
                                                 * seat N-1's value for m ticks from the go:
                                                 * they enter 0 on its BA, the rest 1 */
static unsigned int        SplitM;
static int                 Censor;              /* -C: seat 0 sends seat N-1 no (initial, v)
                                                 * of its own and no unit */
static unsigned int        HoldTo;              /* -6: seats 0..t-1 send no INITIAL of their own
                                                 * under positions 1..this until they fold it */
static int                 Idle;               /* -i: seat N-1 proposes nothing */
static unsigned int        Copies;              /* -J: datagrams sent this many times more */
static int                 TagAudit;            /* -l: the framer's question asked, not obeyed */
static unsigned int        Older;               /* -I: older datagrams played back per send */
static int                 OlderRcv;            /* -h: and only those carrying a recover leg's INITIAL */
static int                 OlderStopped;        /* -I :s: seat N-1 alone counts them stopped */
#define OLDER_KEPT 1024                         /* a seat's recording, a random sample */
static unsigned int        Byz;                 /* -b: seat BzSeat rewrites its tags at its
                                                 * egress: bit 1 no annotations, 2 random names
                                                 * on its agreement rows, 4 its own INITIAL
                                                 * under the genesis; and its exchange parts: 8
                                                 * a sign part byte, 16 a data part byte, 32 a
                                                 * byte short, 64 a description byte */
static unsigned int        BzSeat;              /* the Byzantine seat: N-1, or under -2 N-2 or -O b's */
static unsigned int        BzPick;              /* -O b:s: under -2, the Byzantine seat s, + 1 */
static int                 Accomplice;          /* -a: seat N-2, the dealer's accomplice, sends its
                                                 * exchange parts to seat 0 alone */
static int                 RetainRec;           /* -M [k[/d]]r: the retention k/d records of the
                                                 * longest, recMax, once derived */
static unsigned long       RetainNum;           /* k, 1 unset */
static unsigned long       RetainDen;           /* d, 1 unset */
static int                 RetainSet;           /* -M: the retention declared,
                                                 * one the arm means to wrap */
static unsigned long       RingStart;           /* -M :start: seat N-1's first record at
                                                 * start, the retention wrapping after it */
static unsigned long       RingEnd;             /* -M :ek: 1 + k, seat N-1's first record
                                                 * ending k bytes before the retention's end */
static int                 Partitioned;         /* -x past the others' retention: seat
                                                 * N-1 is beyond recovery, read from
                                                 * the reports, and expected capped */
static unsigned int        Cut;                 /* -x: seat N-1's ingress is cut for this
                                                 * many ticks from the go, and its egress
                                                 * unless -X says otherwise */
static unsigned int        CutEgr = ~0u;        /* -X: seat N-1's egress is cut for this
                                                 * many ticks from the go */
static int                 CutUnitRec;          /* -U r: the cut ends at seat N-1's first record */
static int                 CutLive;             /* -x or -U ticks:l: the live machines carry
                                                 * seat N-1 back, no recover leg started */
static int                 CutPast;             /* -7: the -x cut holds past its ticks until
                                                 * every other correct seat has let go of the
                                                 * machines of the position after seat N-1's
                                                 * last fold */
static int                 HoldKept;            /* -8: seat 0's framer held under a kept
                                                 * assembly's send, the -x cut holding until
                                                 * seat 0 keeps one */
static int                 HoldIdle;            /* -O H: -8's hold between passes too */
static unsigned int        FrmSeat;             /* -O F:s:m:k: the seat whose framer is full */
static unsigned int        FrmM;                /* -O F: 0, or its loop's turns a round */
static unsigned int        FrmK;                /* -O F: the first so many of each round full */
static int                 LetGo;               /* -O L: seat N-1's agreements at their count held
                                                 * from their let-go until a recover leg's INITIAL
                                                 * meets one there, at a position folded */
static int                 KeptOn;              /* -8: seat 0 keeps an assembly, FoldMu */
static int                 HoldOn;              /* -8: seat 0's framer has been held, FoldMu */
static unsigned int        KeptInHand;          /* -O H: seat 0's kept positions its send in hand kept */
/* -O E: a scene, a message's datagrams held at its sender for its release */
#define SCENES 8                        /* a scene a bit of struct dq's scenes */
static struct scene {
  unsigned int  from;                   /* the sender, AC_SEATS for any */
  unsigned int  to;                     /* the receiver */
  unsigned int  by;                     /* the seat whose trace releases them, the receiver's
                                         * own but where the receiver must not hear */
  unsigned int  evAt;                   /* the position the release line is at, 0 for any */
  unsigned int  stBy;                   /* with a start: the seat whose trace says it, */
  unsigned int  stAt;                   /* the position its line is at, 0 for any */
  unsigned int  evM;                    /* the members the release, proof and start lines name */
  unsigned int  pfM;
  unsigned int  stM;
  unsigned int  x;                      /* the member (the tag's BA), AC_SEATS for any */
  unsigned int  pos;                    /* the position, by the sender's names, 0 for any */
  unsigned int  at;                     /* FoldMu: the position the release line named */
  unsigned int  held;                   /* FoldMu: datagrams held, fed to the receiver, */
  unsigned int  fed;
  unsigned int  over;                   /* and not held for want of memory: lost */
  int           cls;                    /* the class, kind and part, -1 for any */
  int           kind;
  int           val;
  int           go;                     /* FoldMu: released */
  int           started;                /* FoldMu: its start said, or none given */
  int           proved;                 /* FoldMu: 1 the proof said, 2 the position left first */
  char          ev[64];                 /* the release: the receiver's trace line saying it */
  char          proof[64];              /* a line of it after, at that position before it
                                         * leaves the live window, "" for none */
  char          st[64];                 /* the start: nothing held before its line, "" for none */
} Scenes[SCENES];
static unsigned int        NScenes;
static struct dq          *ScQ;                 /* FoldMu: the datagrams held, in order */
static struct dq         **ScQt;
static unsigned int        ScOver;              /* FoldMu: datagrams not held for want of memory: lost */
static unsigned int        ScLeft;              /* datagrams held at the stop, never fed */
static unsigned int        ScTagOver;           /* FoldMu: trains not recorded for want of memory */
static unsigned int        HeldGone;            /* -8: seat 0's sends dropped mid-send, their
                                                 * record let go, FoldMu */
static int                 LateDist;            /* -j: the judge expects a member's own re-send
                                                 * past its position's end at some seat */
static unsigned int        OwnOnly;             /* -3: seat N-1 hears only its own broadcasts' rows
                                                 * before this tick */
static const char          NeedSet[] = "kwgasxyhpbfduvco"; /* -O n's letters, a bit each by place */
static unsigned int        Need;                /* -O n: the counts the arm needs, NeedSet's bits */
static unsigned int        DescWait;            /* -0: seat 1's descriptions alone said before they wait */
static unsigned int        NoDescAsk = 2;       /* -4: the seat that asks, 2, or 0 under :a */
static int                 NoDescEnd;           /* -4 :e: seat 1's descriptions to seat 2 dropped until
                                                 * the tick its last link leaves its live
                                                 * window in is over */
static unsigned int        NoDesc;              /* -4: under one position seat 1 holds no unit, and
                                                 * seat 2 hears no agreement before this tick */
static int                 LatePast;            /* -5: a dealer past a position re-sends its unit to
                                                 * a seat whose machines of it are gone */
static int                 LateKept;            /* -5: seat 0 retains the position */
static int                 LateBack;            /* -5: seat N-1 is back */
static unsigned int        StrandAt;            /* -N: seat N-1's data part comes to seat 0
                                                 * from no seat before this tick, from
                                                 * seat N-1 never, under one position */
static int                 LapseWord;           /* -o w: it comes once seat 0's trace says seat 1's
                                                 * word that it is owed nothing is held with the
                                                 * record of that position (": its word") */
static unsigned int        LapseAt;             /* -o: seat N-1's data part comes to seat 0
                                                 * past this tick, and never to seat 1 */
static unsigned int        CutAgr;              /* -q: seat N-1's ingress of the agreement is
                                                 * cut for this many ticks: every class 0 row */
static unsigned int        CutUnit;             /* -U: seat N-1's ingress of the exchange is
                                                 * cut for this many ticks: every class 2
                                                 * row; the agreement's rows and the dealt
                                                 * units arrive */
static unsigned int        Refuse;              /* -O: 1 + the member seat N-1's
                                                 * memory refuses the search of */
static unsigned int        RefuseAt;            /* -O: 0 the search's buffers, 1 the pool's */
static int                 RefuseEver;          /* -O S: and never lifted: seat N-1 stranded on
                                                 * its own memory, capped at the stop */
static int                 Stranded;            /* -O S: seat N-1 capped so, expected */
static int                 MemOnce;             /* -O m: seat N-1's (-O w's) memory refuses each site of
                                                 * a seat gone the first time it is reached */
static unsigned int        MemPath;             /* -O m:p:k: the path of the one site refused */
static unsigned int        MemSite;             /* -O m:p:k: 1 + that site, or 0 for every site */
static unsigned int        MemAgain;            /* -O m:p:k:r: that site refused r more times */
static unsigned long       ClockOff;            /* -O c:s: added to the seats' clock, so it wraps s
                                                 * seconds after the start */
static unsigned long       ClockT0;             /* -O c: the start, us */
static unsigned long       ClockT0Ms;           /* and ms, as BackMs and FoldMs are */
static unsigned long       StartMs;             /* the run's start, ms: the judges compare the
                                                 * stamps as differences from it */
static unsigned long       ClockAt;             /* -O c: s, or ticks with ClockTicks */
static int                 ClockTicks;          /* -O c:Nt: N ticks of the run's tick */
static int                 ClockSet;
static int                 Exec;                /* -V: the one-thread executor: every seat and the
                                                 * operator on main's thread, the wire, the clock
                                                 * and every draw its own */
static unsigned long       ExecT = 1000000000UL; /* -V: its clock, us, every seat's and the operator's,
                                                 * moved only to the next event */
static unsigned long       ExecS = 1000UL;      /* -V: and its seconds and their us, moved by the
                                                 * same steps, so a stamp in ms at 32 bits wraps
                                                 * as a real clock's does, never back to 0 */
static unsigned long       ExecU;
static unsigned long       ExecJitter;          /* -V seed:j: the most a datagram is held past its
                                                 * wire time, us, drawn */
static unsigned long       ExecX[4];            /* -V: its draws, xorshift128 in 32-bit words, from the seed */
static unsigned long       ExecSeq;             /* -V: datagrams put */
static unsigned long       ExecStill;           /* -V: the seats' turns since the clock last moved */
static int                 ExecStall;           /* -V: no seat could run while the operator waited */
/* -V: so many turns with the clock still is a seat due again at once
 * without end: the run a spin, not a run */
#define EXEC_STILL    1000000UL
static struct hseat       *ExecSeat[AC_SEATS];  /* -V: the seats, 0 once one has freed itself */
static struct hseat       *ExecCur;             /* -V: the one in hand, 0 the operator */
static unsigned int        MemSeat;            /* -O w:s: the seat -O m refuses, N-1 unset */
static int                 MemSeatSet;          /* -O w:s given */
static int                 MemMake;             /* -O i: the making refused site by site, and
                                                 * seat N-1's go at each framer */
static unsigned int        CutFrom;             /* -y: the tick the cut begins at */
static int                 CutAtEnd;            /* -y e: CutFrom set once seat N-1's value of the
                                                 * ending link is out */
static unsigned int        CutAtPos;            /* -y pP: CutFrom set once seat N-1's INITIAL of
                                                 * position P is out, P in flight */
static unsigned long       CutFromMs;           /* -y pP: when, FoldMu */
static unsigned int        NLinks;              /* -T: the phases */
static unsigned long       LinkAt[32];          /* -T: each phase's ms since the go */
static int                 LinkTicks;           /* -T Nt=: LinkAt in ticks until the derivation */
static unsigned char       LinkOk[32][100];     /* -T: [phase][a * 10 + b]
                                                 * the link a to b carries */
/* -T: one seat's wire by phase, each seat's thread writing its own row:
 * what it put to its egress, carried or dropped, and what it got from
 * its ingress, [seat][phase][other seat][class * 4 + kind]; the
 * positions its rows named and the rows it got named, by its own count,
 * the lowest and the highest, and the rows it got under a name it had
 * not minted; the positions it folded */
static unsigned int        LinkPut[10][32][10][16];
static unsigned int        LinkRec[10][32][10][16];  /* of the carried, a record's recover leg */
static unsigned int        LinkOld[10][32];     /* rows got naming one behind it */
static unsigned int        LinkCut[10][32][10][16];
static unsigned int        LinkGot[10][32][10][16];
static unsigned int        LinkPos[10][32][4];
static unsigned int        LinkAhead[10][32];
static unsigned int        LinkFold[10][32];
static unsigned int        RcvBuf;              /* -G: seat N-1's socket receive
                                                 * buffer, bytes, below the default */
static unsigned int        PushEvery;           /* -9: seat N-1's socket pushes back
                                                 * every this many sends */
static int                 DescHold;            /* -1: seat N-1's recover descriptions dropped
                                                 * until a leg's INITIAL meets its machine at
                                                 * its count: 1 the first, 2 one from every
                                                 * seat whose description was dropped */
static int                 DescLift;            /* -1: the drop lifted (FoldMu) */
static int                 DescNamed;           /* -1: DescName set (FoldMu) */
static unsigned char       DescName[AC_HASH_MAX]; /* -1: the name of the first description dropped */
static unsigned int        DescLiftTick;        /* -1: seat N-1's tick at the lift */
static unsigned int        DescFoldTick;        /* -1: and at its first fold after it */
static unsigned int        DescLeftTick;        /* -1: and when it next let a position's machines go */
static unsigned int        Freeze;              /* -Q: seat N-1 frozen from -y until the others
                                                 * have let go of this many positions past it */
static pthread_mutex_t     FoldMu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t      FreedCv = PTHREAD_COND_INITIALIZER;
static unsigned int        Freed;               /* the seats whose thread has freed its seat
                                                 * (acFree) and ended, FoldMu, FreedCv */
static unsigned int        Folded[AC_SEATS];      /* -Q, -x rK: each seat's positions folded, FoldMu */
static unsigned int        CutRecs;             /* -x rK: the cut held until every other seat made K records */
static unsigned int        RecMade[AC_SEATS];   /* -x rK: each seat's records made, FoldMu */
static unsigned int        RecGone[AC_SEATS];   /* and let go, FoldMu */
static int                 Ended[AC_SEATS];      /* -Q: each seat's end reported, FoldMu */
static unsigned int        SentAt[AC_SEATS];     /* -b 524288: each seat's newest position it has
                                                  * sent under, FoldMu */
static unsigned int        Left[AC_SEATS];       /* -Q, -7: each seat's positions whose machines
                                                 * it let go, to their records, FoldMu */
/* -b 32768: what a seat holds of the Byzantine seat's recover legs at a
 * position, by the seen hook, FoldMu */
struct seenAt {
  unsigned int  seat;
  int           desc;                 /* its description held */
  unsigned char opened[BITS(AC_SEATS)]; /* by X: the leg's INITIAL fed */
  unsigned char unit[BITS(AC_SEATS)];   /* by X: the unit held */
  unsigned char name[AC_HASH_MAX];
};
static struct seenAt      *Seen;
static unsigned int        Seens;
/* -b 256: the tags the Byzantine seat rewrote, each [receiver][counter,
 * 1 notInitiator, 0 malformed][payload length, two bytes][tag], FoldMu:
 * no correct seat sends one at that length */
#define BYZTAG_SZ          (4 + AC_TAG_SIZE(AC_HASH_MAX))
static unsigned char      *ByzTag;
static unsigned int        ByzTags;
/* -b 256: the shapes past the eleven in hEgress, one a gate term each
 * (ac.c's arrival gates and tagDecide): the class, kind, value and
 * annotation; the member, the initiator and the round, each a code --
 * 0 the sender, 1 the destination, 2 and 3 two other seats, 4 N, 5 a
 * round past the ceiling, 6 a round of 1, 7 0; the payload, 0 none, 1
 * CommitSz - 1 bytes, 2 CommitSz; and 1 where the refusal is that the
 * sender does not initiate it */
static const unsigned char ByzShapes[][9] = {
  {AC_CLS_ACS, BRACHA87_READY, 0, 0, 1, 1, 5, 0, 0},    /* a round past the ceiling */
  {AC_CLS_ACS, BRACHA87_READY, 0, 0, 1, 4, 6, 0, 0},    /* an initiator past N */
  {AC_CLS_ACS, BRACHA87_READY, 0, 0, 1, 0, 6, 2, 0},    /* a payload */
  {AC_CLS_ACS, BRACHA87_BESIDE, 0, 0, 1, 0, 6, 0, 0},   /* a part beside */
  {AC_CLS_DIST, BRACHA87_READY, 0, 0, 0, 1, 7, 2, 0},   /* an initiator not the member */
  {AC_CLS_DIST, BRACHA87_READY, 2, 0, 0, 0, 7, 2, 0},   /* value bit 2 */
  {AC_CLS_DIST, BRACHA87_ECHO, 1, 0, 0, 0, 7, 2, 0},    /* a value on an ECHO */
  {AC_CLS_DIST, BRACHA87_ECHO, 0, 0, 0, 0, 7, 1, 0},    /* a value a byte short */
  {AC_CLS_DIST, BRACHA87_ECHO, 0, 0, 2, 2, 7, 1, 0},    /* another's, a byte short */
  {AC_CLS_DIST, BRACHA87_INITIAL, 0, 0, 0, 0, 7, 1, 0}, /* its own INITIAL a byte short */
  {AC_CLS_DIST, BRACHA87_BESIDE, 0, 0, 1, 1, 7, 2, 1},  /* a part from a seat not its dealer */
  {AC_CLS_DIST, BRACHA87_BESIDE, 0, 1, 0, 0, 7, 2, 0},  /* an annotation on a part */
  {AC_CLS_LEG, BRACHA87_READY, 0, 0, 2, 4, 7, 2, 0},    /* an initiator past N */
  {AC_CLS_LEG, BRACHA87_BESIDE, 2, 0, 2, 0, 7, 2, 0},   /* a part past the data part */
  {AC_CLS_LEG, BRACHA87_READY, 2, 0, 2, 0, 7, 2, 0},    /* value bit 2 */
  {AC_CLS_LEG, BRACHA87_ECHO, 1, 0, 2, 0, 7, 2, 0},     /* a value on an ECHO */
  {AC_CLS_LEG, BRACHA87_ECHO, 0, 0, 2, 0, 7, 1, 0},     /* a value a byte short */
  {AC_CLS_LEG, BRACHA87_BESIDE, 1, 0, 1, 0, 7, 2, 0},   /* the receiver's own unit carried back */
  {AC_CLS_LEG, BRACHA87_BESIDE, 1, 0, 2, 3, 7, 2, 1},   /* a part from a seat not its initiator */
  {AC_CLS_LEG, BRACHA87_READY, 0, 0, 2, 0, 6, 2, 0},    /* a round */
  {AC_CLS_RCV, BRACHA87_READY, 0, 0, 2, 4, 1, 2, 0},    /* an initiator past N */
  {AC_CLS_RCV, BRACHA87_READY, 0, 0, 2, 1, 1, 2, 0},    /* the initiator its returner */
  {AC_CLS_RCV, BRACHA87_READY, 0, 0, 3, 2, 1, 2, 0},    /* from neither */
  {AC_CLS_RCV, BRACHA87_READY, 0, 0, 3, 0, 2, 2, 0},    /* to neither */
  {AC_CLS_RCV, BRACHA87_READY, 0, 0, 1, 0, 1, 2, 0},    /* the member its returner */
  {AC_CLS_RCV, BRACHA87_BESIDE, 3, 0, 2, 0, 1, 2, 0},   /* a part past the description */
  {AC_CLS_RCV, BRACHA87_READY, 2, 0, 2, 0, 1, 2, 0},    /* value bit 2 */
  {AC_CLS_RCV, BRACHA87_ECHO, 1, 0, 2, 0, 1, 2, 0},     /* a value on an ECHO */
  {AC_CLS_RCV, BRACHA87_ECHO, 0, 0, 2, 0, 1, 1, 0},     /* a value a byte short */
  {AC_CLS_RCV, BRACHA87_BESIDE, AC_PART_DESC, 0, 2, 0, 1, 0, 0},  /* a description short of its bitmap */
  {AC_CLS_RCV, BRACHA87_BESIDE, 0, 0, 2, 1, 0, 2, 1}    /* a part from the returner */
};
/* -f 13: the second value, as the dealer's INITIAL to a seat below t
 * carried it, and its position, FoldMu */
static unsigned char       PoolV[AC_HASH_MAX];
static unsigned int        PoolAt;
static int                 PoolInit;            /* -f 13:i: the first value's INITIALs to seat t
                                                 * dropped four ticks, so its unit lands without one */
static int                 PoolSame;            /* -f 13:o: the second value at the first's slot */
static int                 PoolHold;            /* -f 13:h (1): the dealer sends seat t nothing of the
                                                 * second value's position past its sign part;
                                                 * -f 13:w (2): past its sign and data parts */
static int                 RetHold;             /* -b 32768: seat N-1 holds the description it waits on */
/* -b 65536: the Byzantine seat's noops of a later position, by X, and
 * the X whose leg to seat N-1 at position 1 carried one, + 1 */
static unsigned char      *RelPart;
static unsigned int       *RelLen;
static unsigned int        RelX;
static unsigned int        RelWant;             /* the member its scenes name, + 1; 0 any */
/* -b 32768: the Byzantine seat's recover legs to a seat at a position */
struct bzLeg {
  unsigned int  dest;
  unsigned int  first;                /* the leg whose description went first, its X + 1 */
  unsigned char sent[BITS(AC_SEATS)]; /* by X: its INITIAL sent */
  unsigned char name[AC_HASH_MAX];
};
static unsigned int        ApiLate;             /* a deal taken after the go, acAvailable not -1
                                                 * at the chain's last link or not 1 inside an
                                                 * ask, or the counters read inside a report
                                                 * not the seat's, any seat: FoldMu */
struct hwAt {
  unsigned int  gen;
  unsigned int  off;
  unsigned char seen;                 /* a seat has folded the position */
  unsigned char set;
  unsigned char apex[AC_HASH_MAX];
};
static struct hwAt        *HwAt;                /* [position][signer] the first seat's high water at
                                                 * its fold of the position, FoldMu */
static unsigned long      *FoldMs;              /* the harness's clock at each seat's fold
                                                 * of each link, seat by link, FoldMu */
static unsigned long      *LeftMs;              /* and at its letting go of each position's
                                                 * machines, as it said so: with FoldMs and
                                                 * BackMs what decides whether seat N-1
                                                 * folded on what the ring held, never a seat's */
static unsigned long       BackMs;              /* -x, -Q: seat N-1's return, its cut's end
                                                 * or its thaw, FoldMu */
static unsigned int        FrozeAt;             /* -Q: the frozen seat's
                                                 * positions folded at its freeze */
static unsigned long       RejoinMs;            /* -Q: from the thaw until it was within
                                                 * one position of every other seat */
static int                 Rejoined;
static int                 Thawed;              /* -Q: the freeze came and ended */
static int                 CutAll;              /* -Y: the cut is every seat's: the network dark */
static unsigned int        PauseFrom;           /* -Z from:len: every seat but N-1 proposes nothing
                                                 * from this tick for this many ticks */
static unsigned int        PauseLen;
static unsigned int        PauseAtPos;          /* -Z fK:len: each seat's pause from its own fold
                                                 * of position K */
static unsigned int        PauseToPos;          /* -Z from:fK: each seat's pause to its own fold
                                                 * of position K, a state; PauseLen then ~0u */
static int                 PlayBack;            /* -O J: T seats' first description to seat N-1 past its return
                                                 * under a name nobody mints */
#define SAID_NAMES 16
static int                 SayFalse;            /* -O Y: past seat N-1's return every seat's description to it again
                                                 * is under a proof that fails */
static unsigned int        PlayedBack;          /* -O J: so renamed, FoldMu */
static unsigned int        ByzJunk;             /* -b 4194304: descriptions said under the name nobody
                                                 * mints, FoldMu */
static unsigned int        Pause2At;            /* -Z given again, fK:len: a second pause, from each
                                                 * seat's own fold of position K */
static unsigned int        Pause2Len;
static unsigned long       Pause2Ms;            /* and when the first seat's was over, FoldMu */
static int                 PauseAfter;          /* -Z: a paused seat proposed past the pause, FoldMu */
static int                 PauseSeen;           /* -Z fK: some seat folded K, FoldMu */
static int                 Dead;                /* -x and -X at or past the cap: seat N-1 is
                                                 * dead for the run, and the judge expects it
                                                 * capped with nothing launched */
/* the declared network, applied at each seat's sendto */
static unsigned int        DropPct;             /* -D: steady loss */
static unsigned int        DelayMs;             /* -L: a datagram's delay, uniform 0..DelayMs, the
                                                 * path's delay declared */
static int                 DelayFixed;          /* -L ms:f: every datagram's delay DelayMs */
static unsigned int        SizeRowMs;           /* -S's past its slash, its answer to a row */
static unsigned int        SizeMs;              /* -S ms: the host's answer a sizing measured,
                                                 * declared as hostMs and never applied */
static int                 Shaken;              /* Disturbed, -V aside */
static int                 Disturbed;           /* an option past the deployment's own: a fault,
                                                 * loss, delay, cut, hold, ring's placement or
                                                 * scene, so no SIZING: */
static unsigned int        IgrTable;            /* -L :n: every seat's ingress framer table, n entries */
static unsigned int        BurstLen;            /* -B: Gilbert-Elliott, the mean burst in ms */
static unsigned int        BurstDrop    = 90;   /* -K: loss in a burst */
static int                 Trace;

static void *
rmd128Alloc(
  void
){
  return (malloc(rmd128tsize()));
}

static void *
rmd160Alloc(
  void
){
  return (malloc(rmd160tsize()));
}

static void *
sha256Alloc(
  void
){
  return (malloc(sha256tsize()));
}

static void *
sha3256Alloc(
  void
){
  return (malloc(sha3256tsize()));
}

static void *
sha3512Alloc(
  void
){
  return (malloc(sha3512tsize()));
}

static const struct acHash Suites[] = {
  { "rmd128", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128update
  , (void (*)(void *, unsigned char *))rmd128final, rmd128ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, RMD128_SZ, 4 },
  { "rmd160", rmd160Alloc, rmd160tsize, (void (*)(void *))rmd160init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd160update
  , (void (*)(void *, unsigned char *))rmd160final, rmd160ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd160kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd160khmac, rmd160hkdf, RMD160_SZ, 0 },
  { "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
  , (void (*)(void *, const unsigned char *, unsigned int))sha256update
  , (void (*)(void *, unsigned char *))sha256final, sha256ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha256kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha256khmac, sha256hkdf, SHA256_SZ, 5 },
  { "sha3256", sha3256Alloc, sha3256tsize, (void (*)(void *))sha3256init
  , (void (*)(void *, const unsigned char *, unsigned int))sha3256update
  , (void (*)(void *, unsigned char *))sha3256final, sha3256ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha3256kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha3256khmac, sha3256hkdf, SHA3256_SZ, 5 },
  { "sha3512", sha3512Alloc, sha3512tsize, (void (*)(void *))sha3512init
  , (void (*)(void *, const unsigned char *, unsigned int))sha3512update
  , (void (*)(void *, unsigned char *))sha3512final, sha3512ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha3512kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha3512khmac, sha3512hkdf, SHA3512_SZ, 6 },
};

/* a suite of 8 bytes, rmd128's first eight: as the commit role, narrow
 * enough that at many seats a description is longer than any part */
static void
rmd128final8(
  void *c
 ,unsigned char *h
){
  unsigned char f[RMD128_SZ];

  rmd128final(c, f);
  memcpy(h, f, 8);
}

static const struct acHash Sign8 = { "rmd128/8", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128update
  , rmd128final8, rmd128ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, 8, 3 };

/* a commit role of 2 bytes, rmd128's first two: beside a sign role of
 * 64 at four seats, a rotation's sign part carrying the end is the
 * longest, 3 bytes past a payload's */
static void
rmd128final2(
  void *c
 ,unsigned char *h
){
  unsigned char f[RMD128_SZ];

  rmd128final(c, f);
  memcpy(h, f, 2);
}

static const struct acHash Commit2 = { "rmd128/2", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128update
  , rmd128final2, rmd128ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, 2, 1 };

/* a kdf role's keyed state of no bytes, and one so wide that 256 of
 * them pass what an unsigned int counts: the derivation refuses both */
static unsigned int
ktsize0(
  void
){
  return (0);
}

static unsigned int
ktsizeMax(
  void
){
  return ((unsigned int)-1 / AC_SEATS + 1);
}


static struct acPar P;                  /* the harness's deal: what main
                                         * fills and every seat copies */
static struct acTest Knobs;             /* the knobs (-m, -d, -r, -g,
                                         * -P) every seat's hooks carry */
static int Fault;
/* the seats a run makes faulty: the seat of -b, the dealer of -f, its
 * accomplice of -a, the censor of -C.  The judge reads what they report
 * and owes them nothing: no end, no report it does not give, and no
 * seat's reports are read from theirs alone */
#define FAULTY(s) ((Byz && (s) == BzSeat) || (Fault && (s) == N - 1) || (Accomplice && (s) == N - 2) || (Censor && !(s)))

/* one commit-role hash over a buffer, the judge's */
static void
hHash(
  const unsigned char *b
 ,unsigned int l
 ,unsigned char *o
){
  const struct acPar *S;
  void *x;

  S = &P;
  if (!(x = Commit->alloc())) {
    memset(o, 0, CommitSz);
    return;
  }
  Commit->init(x);
  Commit->update(x, b, l);
  Commit->final(x, o);
  free(x);
}

/* seat x's blob: a compressible text, distinct per seat and, by its
 * first four letters, per ordinal, that the operator hands x and an
 * assembler regenerates to check its recovery; under -u bytesr past
 * those letters a xorshift's high bytes, seeded by the seat and the
 * ordinal, which no byte-wise code compresses */
static void
blobFill(
  unsigned int x
 ,unsigned int inst
 ,unsigned char *b
){
  unsigned long r;
  unsigned int k;
  unsigned int o;

  r = (((x + 1UL) * 2654435761UL ^ (inst + 1UL) * 40503UL) & 0xffffffffUL) | 1;
  for (o = inst, k = 0; k < BlobLen; ++k)
    if (k < 4) {
      b[k] = 'A' + o % 26;
      o /= 26;
    } else if (BlobRaw) {
      r ^= r << 13 & 0xffffffffUL;
      r ^= r >> 17;
      r ^= r << 5 & 0xffffffffUL;
      b[k] = r >> 24 & 0xff;
    } else
      b[k] = 'A' + (x * 31 + inst * 13 + k * 7 + (k >> 5)) % 26;
}

static const char *
verdictName(
  unsigned char v
){
  switch (v) {
  case AC_PASS:      return ("message");
  case AC_EXHAUSTED: return ("no message, exhausted");
  case AC_BUDGET:    return ("no message, budget spent");
  case AC_INCONSISTENT: return ("no message, the commitment inconsistent");
  default:                return ("none yet");
  }
}


/*
 * The operator's deal to one seat (the roster): for every other seat
 * its id, its address, the pair secret and its MLS public key.  Wiped
 * on release, whichever side releases it.
 */
struct rosterEntry {
  struct sockaddr_in addr;
  unsigned char      psk[AC_PSK];
  unsigned char      pub[AC_HASH_MAX];
  unsigned char      id;
};

struct roster {
  unsigned int       cnt;             /* N - 1 entries; 0 is the go */
  unsigned char      genesis[AC_HASH_MAX]; /* the chain's dealt base: public, dealt
                                            * so every seat folds from one place */
  struct rosterEntry e[1];
};

static void
rosterDealloc(
  void *v
){
  struct roster *r;

  r = v;
  if (r) {
    memset(r, 0, sizeof (*r) + (unsigned long)r->cnt * sizeof (r->e[0]));
    free(r);
  }
}

/* what a seat reports of one instance */
struct instRes {
  unsigned long puts;
  unsigned long gets;
  unsigned int  launchTick;
  unsigned int  subsetTick;
  unsigned int  foldTick;
  unsigned int  endTick;              /* retention let its record go; 0:
                                       * still retained at the report */
  unsigned int  cnt;                  /* the subset's size */
  unsigned int  legCnt;
  unsigned int  rot;
  unsigned int  noop;
  unsigned int  promo;
  unsigned int  ending;               /* members carrying the end */
  unsigned char launched;
  unsigned char end;                  /* the chain's last link */
  unsigned char complete;             /* SUBSET was output */
  unsigned char stepped;
  unsigned char subset[BITS(AC_SEATS)];
  unsigned char link[AC_HASH_MAX];
};


/*
 * The seat's own count of its wire, beside the framers': what sendto
 * took and recvfrom gave, what was still in the socket at the stop,
 * what a cut's end took unread, what the declared network dropped,
 * and what the kernel refused at the send.  The two framer refusals
 * and -L's drop are defects.
 */
struct wire {
  unsigned long memDone[AC_MEM_PATHS];  /* -O m: the sites refused, a bit a site, by path */
  unsigned int goRefused;               /* -O i: seat N-1's acGo calls refused */
  unsigned int memAgainLeft;            /* -O m:p:k:r: its r refusals again not taken */
  unsigned long rcvBytes[3][4];       /* -1: recover legs' message bytes said, before the
                                       * lift, after it under the held position's name,
                                       * after it under another, by kind: toward seat
                                       * N-1, or at seat N-1 its own */
  unsigned int rcvSaid[3][4];         /* -1: and those messages */
  unsigned int descHeld;              /* -1: descriptions dropped at seat N-1 */
  unsigned int startsAtLift;          /* -1: recover legs started here by the lift */
  unsigned int rcvAgain;              /* acTest.h's three, at a live position */
  unsigned int rcvAgainLive;
  unsigned int rcvAgainLate;
  unsigned int rcvAgainHeld;          /* -O L: and of those, the agreement at its count, held */
  unsigned int letGoWaits;            /* -O L: the let-gos it deferred */
  unsigned int frmHeld;               /* -O F: Puts not asked, the framer full */
  unsigned int sentTo[AC_SEATS];      /* what sendto took, by destination, on the path
                                       * an arm with no fault takes (SIZING:) */
  unsigned int sent;
  unsigned int recv;
  unsigned int unread;
  unsigned int stressed;
  unsigned int refused;
  unsigned int noBufs;                /* sends the kernel pushed back, ENOBUFS: tried again */
  unsigned int pushed;                /* sends answered 0, the socket's push back, every reason */
  unsigned int pushSame;              /* the send after one: the datagram pushed back, again */
  unsigned int pushOther;             /* or another: the datagram did not stay due */
  unsigned int dqDrop;                /* -L could not hold a datagram */
  unsigned int dqLeft;                /* -L: datagrams still held at the stop, never sent */
  unsigned int cut;                   /* -x, -X, -U, -S: messages dropped at the cut */
  unsigned int cutIn;                 /* -x: of them, its ingress's */
  unsigned int cutUnit;               /* of those, unit parts */
  unsigned int cutDrain;              /* -x: datagrams the cut's end took unread, also
                                       * in cut beside its messages: sent, never
                                       * received, and no kernel's loss */
  unsigned int censored;              /* -C: INITIALs with their units the dealer withheld */
  unsigned int held;                  /* -6: INITIALs of its own a seat held to its fold */
  unsigned int tagPred;               /* -l: arrivals the framer's question would have refused */
  unsigned int tagBad;                /* -l: of those, ones proved or replied to */
  unsigned int faultDealt;            /* -f 7, -f 8, -f 10, -f 11, -f 12, -f 13, -f 14, -f 15, -f 16:
                                       * the second signature was made and dealt */
  unsigned int slotKind;              /* -f 15: sign parts refused as a kind their slot is not */
  unsigned int sigShape;              /* sign parts refused by their signature's structure */
  unsigned int descAt;                /* -b 64: descriptions refused, a bit a check (acTest.h) */
  unsigned int unprovedAt;            /* the re-send sites met unproved, a bit a site (acTest.h) */
  unsigned int legReplaced;           /* -b 65536: sign parts on a leg under its (initial, v)
                                       * that replaced one held under another apex */
  unsigned int offReplaced;           /* -f 13: of the sign parts replaced, those at the same offset */
  unsigned int searchOther[2];        /* -b 65536: the fold's and the reports' searches past a part
                                       * under another apex (acTest.h) */
  unsigned int stoppedUnfolded;       /* -I :s: value broadcast rows counted stopped at a
                                       * position let go at its count, unfolded */
  unsigned int recDataNone;           /* -b 1048576: data parts at a record holding their member with none */
  unsigned int legUnderOther;         /* -b 512 with -O E: a unit's copy at a leg under another value */
  unsigned int recValOther;           /* -b 512 with -O E: a recover leg's INITIAL at a record holding X's other value */
  unsigned int valOther;              /* -f 14: verified sign parts refused as not the
                                       * value accepted for their signer */
  unsigned int booked;                /* -f 16: verified rotations refused from the book */
  unsigned int descGone;              /* -0: descriptions owed whose record was let go */
  unsigned int walkEnd;               /* any copy's room walk past the retention's end (acTest.h) */
  unsigned int lapseGo;               /* -o w: seat 0's release, seat 1 owed nothing with its record */
  unsigned int poolNoInit;            /* -f 13:i: seat t's units refused as a second apex, no (initial, v) */
  unsigned int cutRecHeld;            /* -x rK: at the cut's end every other seat held its first record */
  unsigned int wrapCatch;             /* -x rK: a record let go at another seat while seat N-1 was behind it */
  unsigned int qGrown;                /* -O q:n: the hand-back queue grown (acTest.h) */
  unsigned int keptGrown;             /* -O k:n: the kept table grown (acTest.h) */
  unsigned int replySkipped;          /* a leg reply passed over, its leg at its count (acTest.h) */
  unsigned int remakeInHand;          /* a recover leg freed to be made again, a send in hand (acTest.h) */
  unsigned int letGoStep;             /* a pass's agreement step ended at its let-go (acTest.h) */
  unsigned int letGoHand;             /* a send in hand dropped at its agreement's let-go (acTest.h) */
  unsigned int letGoOwed;             /* sends owed, cleared at their agreement's let-go (acTest.h) */
  unsigned int saidFalse;             /* one said again under a proof that fails (acTest.h) */
  unsigned int saidAgain;             /* a held description said again, a reason to launch (acTest.h) */
  unsigned int pastFirst;             /* units not said a first time, the returner past them (acTest.h) */
  unsigned int drained;               /* ticks that found the framer empty (acTest.h) */
  unsigned int sweptSoon[3];          /* sweeps sooner than their cadence (acTest.h) */
  unsigned int sweptAgain[4][4];      /* sweeps' messages sent over their last copy (acTest.h) */
  unsigned int ownPast;               /* own units re-sent a returner past them (acTest.h) */
  unsigned int outPast;               /* left-out values not re-sent a seat past them (acTest.h) */
  unsigned int firstPast;             /* first sayings to a seat past them, an exchange leg's, */
  unsigned int owedPast;              /* and values the subset holds re-sent one (acTest.h) */
  unsigned int lost;                  /* -z l's sends lost (acTest.h) */
  unsigned int keptGrownLeave;        /* of keptGrown, at a leaving (acTest.h) */
  unsigned int dataBeside;            /* a data part refused beside a rotation or noop (acTest.h) */
  unsigned int unlikeHeld[2][2];      /* a data part where one unlike it is held (acTest.h) */
  unsigned int descPast;              /* -4 :e: seat 1's descriptions to the asker said past
                                       * its last link's leaving */
  unsigned int foldEgrCut;            /* -X past -x: seat N-1's folds with its ingress healed
                                       * and its egress still cut */
  unsigned int heldOther;             /* -f 13: units held under the value accepted for
                                       * their signer, another (initial, v) held */
  unsigned int ringPlaced;            /* -M :start: the first record placed at start */
  unsigned int walkWrap;              /* -M :start: the first copy's room walk stepping to
                                       * the retention's start where the step decides */
  unsigned int byz;                   /* -b: tags rewritten at the egress */
  unsigned int byzOld;                /* -b 524288: INITIALs sent as an older sign part */
  unsigned int byzMal;                /* -b 256: those taken by the library here, for */
  unsigned int poolEcho;              /* -f 13: its ECHOs, READYs and leg INITIALs under the
                                       * second value */
  unsigned int bzDesc;                /* -b 4096: descriptions of BzSeat's held */
  unsigned int poolHeld;              /* -f 13:h: the dealer's rows to seat t it dropped */
  unsigned int poolLeg;               /* -f 13: its exchange leg's INITIALs of X there, the
                                       * first value's */
  unsigned int byzNotInit;            /* malformed, and for not their initiator's */
  unsigned int withheld;              /* -a: exchange parts withheld at the egress */
  unsigned int agreed;                /* this seat's blobs agreed */
  unsigned int notGiven;              /* this seat's payloads agreed whose bytes are not the
                                       * ones it gave when asked: a queue in the seat */
  unsigned int hwEarly;               /* at a fold, a signer's high water set with the
                                       * signer in no subset this seat folded */
  unsigned int hwMissing;             /* not set with the signer in one */
  unsigned int hwPos;                 /* set at another position than the last fold
                                       * with the signer in its subset */
  unsigned int hwMoved;               /* a non-member's high water moved since the last fold */
  unsigned int hwSplit;               /* unlike another seat's at its fold of the position */
  unsigned int hwStale;               /* a member that left its signer's high water where
                                       * it was: folded at or below it, not the value there */
  unsigned int hwAgain;               /* a member that is its signer's value at the high
                                       * water presented again (-f 17) */
  unsigned int skipped;               /* -z: blobs a subset left out let go, the next given */
  unsigned int endInAsk;              /* -e :p: asks that called the end, then gave a message */
};

/* a datagram held to its -L deadline, or by -O E to its release */
struct dq {
  struct dq    *next;
  unsigned long due;                  /* -L: its deadline; -V: its arrival */
  unsigned long seq;                  /* -V: its put, so arrivals at one moment keep their order */
  unsigned int  len;
  unsigned char to;                   /* -O E: its receiver */
  unsigned char scenes;               /* -O E: the scenes holding it, a bit each:
                                       * it goes when every one is released */
  unsigned char b[1];                 /* -L: [addrlen][addr][wire]; -O E: [wire] */
};

/* -O E's releases and proofs: a letter, and the words of the trace line
 * that says it, %u the scene's member or the one the letter names */
static const struct scEv {
  const char *s;
  char        c;
} ScEvs[] = {
  { "leaving the live window with %u under threshold", 'u' },
  { "description of %u held", 'd' },
  { "accepted %u's value", 'a' },
  { "report: %u's message", 'r' },
  { "DISCOVER: SUBSET", 'D' },
  { "folded: link", 'f' },
  { "its assembly kept with its record", 'k' },
  { "leaves the live window", 'l' },
  { "a part of its distribution past its record: a newer copy", 'c' },
  { "leg (X=%u S=%u) opened here", 'o' },
  { "replaces one under another apex", 'x' },
  { "a row of %u names this retained position", 'R' },
  { "its record's machines let go", 'M' },
  { "past the end's abandon", 'z' }
};

/*
 * A seat's word up to the operator, by kind, the kind read first: 0 the
 * chain's report of an instance, at its fold -- the chain hash before
 * it, the subset, every member's hash and the chain hash after it; 2
 * the messages' report of one member of an instance, at that member's
 * end here -- the chain hash before the instance, the member's hash,
 * the message or why none, the message in the tail; 3 the seat's end,
 * every instance's record and the counters; 1 the counters at the stop.
 * One allocation each, the channel's free its dealloc.
 */
struct resHdr {
  unsigned int  inst;                  /* the instance, 1..; 0 for the seat's */
  unsigned int  tick;
  unsigned char self;
  unsigned char kind;
  unsigned char member;                /* kind 2: X */
};

struct memberResult {
  struct resHdr hdr;
  unsigned int  msgLen;
  unsigned int  shares;                /* the parts in the pool at the report */
  unsigned int  shards;
  unsigned int  tries;
  unsigned int  name;                  /* the harness: the blob's name, from the
                                        * context and slot the signature says */
  unsigned char verdict;               /* VERDICT_* */
  unsigned char mkind;                 /* 0 a payload, AC_ROTATION, AC_NOOP */
  unsigned char known;                 /* the member's hash is held: a
                                        * sign part under its agreed value */
  unsigned char prev[AC_HASH_MAX];     /* the chain hash before the instance */
  unsigned char value[AC_HASH_MAX];    /* the agreed hash */
  unsigned char hash[AC_HASH_MAX];     /* a payload's message hash, from the signed header */
  unsigned char heldShares[BITS(AC_SEATS)];      /* the leaves in the pool at the report */
  unsigned char heldShards[BITS(AC_SEATS)];
  unsigned char badShares[BITS(AC_SEATS)];       /* of those, off the re-encode */
  unsigned char badShards[BITS(AC_SEATS)];
  unsigned char msg[1];                /* the message, msgLen bytes */
};

struct processResult {
  struct resHdr hdr;
  struct rsecFrmEgrCtrs ec;            /* kind 1: the framers' counters at the stop */
  struct rsecFrmIgrCtrs ic;
  struct wire   w;                     /* kind 1: the seat's own count of its wire */
  unsigned int  launched;              /* kind 3: the positions folded */
  unsigned int  endPos;                /* kind 3: the position the chain
                                        * ended at here, 0 for none */
  unsigned int  unitLen;               /* this seat's largest own unit, bytes */
  unsigned int  cnt;                   /* kind 0: the subset's size */
  unsigned int  rot;
  unsigned int  noop;
  unsigned int  promo;
  struct acCounters c;                 /* kinds 1 and 3 */
  struct acSeatCounters sc[AC_SEATS];  /* kinds 1 and 3: what this seat
                                        * counts of each other seat */
  unsigned char capped;
  unsigned char exited;                /* kind 3: the seat stopped on its own, its end run */
  unsigned char end;                   /* kind 0: the chain's last link */
  unsigned char ceiling;               /* kind 0: the ACS seat stopped at the round ceiling */
  unsigned char complete;              /* kind 0: SUBSET was output */
  unsigned char stepped;               /* kind 0: folded, the link below */
  unsigned char head[AC_HASH_MAX];     /* kind 3: the chain's head */
  unsigned char prev[AC_HASH_MAX];     /* kind 0: the chain hash before the instance */
  unsigned char link[AC_HASH_MAX];     /* and after it */
  /* kind 3: Slots records; behind them kind 0's tables by X (RP_*): X's
   * hash (a payload's message hash; a rotation's or noop's value), its
   * kind (0 a payload, AC_ROTATION, AC_NOOP), whether it was promoted
   * to its successor at this fold (the book's move), the subset's
   * bitmap, the bitmap of the X whose hash is held, what this seat
   * entered in each X's agreement, the round it decided at, and whether
   * its value carries the end */
  struct instRes ir[1];
};
#define RP_SZ             (sizeof (struct processResult) + (Slots - 1) * sizeof (struct instRes) \
                           + N * (CommitSz + 5) + 2 * BITS(N))
#define RP_HASH(rp, x)    ((unsigned char *)((rp)->ir + Slots) + (x) * CommitSz)
#define RP_MKIND(rp)      ((unsigned char *)((rp)->ir + Slots) + N * CommitSz)
#define RP_PROMOTED(rp)   (RP_MKIND(rp) + N)
#define RP_SUBSET(rp)     (RP_PROMOTED(rp) + N)
#define RP_KNOWN(rp)      (RP_SUBSET(rp) + BITS(N))
#define RP_ENTERED(rp)    (RP_KNOWN(rp) + BITS(N))
#define RP_ROUND(rp)      (RP_ENTERED(rp) + N)
#define RP_ENDING(rp)     (RP_ROUND(rp) + N)

/* -V: a seat's turn, the earliest due (the operator's own wait, until:
 * none past it); 0 where none is */
static int execStep(int bounded, unsigned long until);

/* the clock the seats and the judge read: the monotonic one, or under
 * -V the executor's */
static void
monoNow(
  struct timespec *ts
){
  if (Exec) {
    ts->tv_sec = ExecS;
    ts->tv_nsec = ExecU * 1000;
  } else
    clock_gettime(CLOCK_MONOTONIC, ts);
}

/* -V: the next draw, 32 bits (xorshift128) */
static unsigned long
execDraw(
  void
){
  unsigned long t;

  t = (ExecX[0] ^ ExecX[0] << 11) & 0xffffffffUL;
  ExecX[0] = ExecX[1];
  ExecX[1] = ExecX[2];
  ExecX[2] = ExecX[3];
  ExecX[3] = (ExecX[3] ^ ExecX[3] >> 19 ^ t ^ t >> 8) & 0xffffffffUL;
  return (ExecX[3]);
}

/* the harness's randomness, the seats' (hRandom) and its own: the
 * system's, or under -V the seed's */
static void
rndBuf(
  void *b
 ,unsigned int l
){
  unsigned char *p;

  if (!Exec) {
    arc4random_buf(b, l);
    return;
  }
  for (p = b; l; --l)
    *p++ = execDraw() >> 24;
}

/* below n, 0 for an n of 0, as arc4random_uniform */
static unsigned long
rndUniform(
  unsigned long n
){
  if (!Exec)
    return (arc4random_uniform(n));
  return (n ? execDraw() % n : 0);
}

/*
 * -V: the operator's links in memory, a record a node: one thread
 * cannot wait on a full socket.  Each end is named by its socketpair
 * fd, which stays open beside it; what one end sends the other end's
 * queue holds, and an end closed reads as closed at the other.
 */
struct opm {
  struct opm   *next;
  unsigned int  len;
  unsigned char b[sizeof (void *)];
};
struct opLink {
  struct opm   *head;
  struct opm   *tail;
  int           fd;
  int           peer;
  int           shut;
};
static struct opLink       OpLink[2 * AC_SEATS];
static unsigned int        OpLinks;

/* -V: a word at fd's end: -1 none yet, 0 the other end closed */
static long
opTake(
  int fd
 ,void *b
 ,unsigned int l
){
  struct opLink *k;
  struct opLink *j;
  struct opm *m;
  long n;

  for (k = OpLink; k < OpLink + OpLinks && k->fd != fd; ++k)
    ;
  if (k == OpLink + OpLinks)
    return (0);
  if ((m = k->head)) {
    if (!(k->head = m->next))
      k->tail = 0;
    n = m->len < l ? m->len : l;
    memcpy(b, m->b, n);
    free(m);
    return (n);
  }
  for (j = OpLink; j < OpLink + OpLinks && j->fd != k->peer; ++j)
    ;
  return (j == OpLink + OpLinks || j->shut ? 0 : -1);
}

/* -V: fd's end has a word, or its other end is closed */
static int
opReady(
  int fd
){
  struct opLink *k;
  struct opLink *j;

  for (k = OpLink; k < OpLink + OpLinks && k->fd != fd; ++k)
    ;
  if (k == OpLink + OpLinks || k->head)
    return (1);
  for (j = OpLink; j < OpLink + OpLinks && j->fd != k->peer; ++j)
    ;
  return (j == OpLink + OpLinks || j->shut);
}

/* an end of a link closed: under -V what it held goes with it */
static void
opClose(
  int fd
){
  struct opLink *k;
  struct opm *m;

  if (Exec)
    for (k = OpLink; k < OpLink + OpLinks; ++k)
      if (k->fd == fd) {
        k->shut = 1;
        while ((m = k->head)) {
          k->head = m->next;
          free(m);
        }
        k->tail = 0;
      }
  close(fd);
}

/*
 * The operator's link, one socketpair a seat: a record is a pointer,
 * the thing it points to passing with it, or a one-byte word.  These
 * wait: the bootstrap, the stop and main, never the seat's loop.  Under
 * -V the operator's wait is the seats' turns, and a seat never waits
 * here: it returns to the executor until its word is there.
 */
static int
opSend(
  int fd
 ,const void *b
 ,unsigned int l
){
  if (Exec) {
    struct opLink *k;
    struct opLink *j;
    struct opm *m;

    for (k = OpLink; k < OpLink + OpLinks && k->fd != fd; ++k)
      ;
    if (k == OpLink + OpLinks || k->shut)
      return (0);
    for (j = OpLink; j < OpLink + OpLinks && j->fd != k->peer; ++j)
      ;
    if (j == OpLink + OpLinks || j->shut || l > sizeof (m->b) || !(m = malloc(sizeof (*m))))
      return (0);
    m->next = 0;
    m->len = l;
    memcpy(m->b, b, l);
    if (j->tail)
      j->tail->next = m;
    else
      j->head = m;
    j->tail = m;
    return (1);
  }
  for (;;) {
    struct timespec ts;

    if (send(fd, b, l, 0) >= 0)
      return (1);
    if (errno != EAGAIN && errno != ENOBUFS && errno != EINTR)
      return (0);
    ts.tv_sec = 0;
    ts.tv_nsec = 1000000L;
    nanosleep(&ts, 0);
  }
}

static unsigned int
opRecv(
  int fd
 ,void *b
 ,unsigned int l
){
  struct pollfd pf;
  long n;

  if (Exec) {
    while ((n = opTake(fd, b, l)) < 0)
      if (ExecCur || !execStep(0, 0))
        return (0);
    return (n);
  }
  pf.fd = fd;
  pf.events = POLLIN;
  for (;;) {
    if ((n = recv(fd, b, l, 0)) >= 0)
      return (n);
    if (errno != EAGAIN && errno != EINTR)
      return (0);
    poll(&pf, 1, -1);
  }
}

/* the operator's wait on the seats' links: under -V the seats' turns
 * until one holds a word, -1 where no seat can take one */
static int
opPoll(
  struct pollfd *pf
 ,unsigned int n
){
  unsigned int i;
  int c;

  if (!Exec)
    return (poll(pf, n, -1));
  for (;;) {
    for (c = 0, i = 0; i < n; ++i)
      if ((pf[i].revents = pf[i].fd >= 0 && opReady(pf[i].fd) ? POLLIN : 0))
        ++c;
    if (c)
      return (c);
    if (!execStep(0, 0)) {
      fprintf(stderr, "-V: no seat can run, at %lu.%06lu s, the operator waiting on them\n", ExecS, ExecU);
      ExecStall = 1;
      errno = EIO;
      return (-1);
    }
  }
}

/*
 * The harness: one thread a seat, binding one seat of the library and
 * owning what the library does not -- the socket, the operator's link,
 * the clock, the declared network applied at its send, and the knobs,
 * which act through the library's test hooks on the messages and at the
 * wire on the datagrams.  The seat's reports become the operator's
 * records.  Under -V every seat runs on the operator's thread, the
 * executor's, which owns the wire and the clock too.
 */
struct hseat {
  struct ac  *seat;
  struct dq          *dq;             /* -L: datagrams held to their delay, by deadline */
  unsigned char      *ibuf;           /* a datagram received: DgramMax + 1, so a longer one shows,
                                       * and beside it the datagram last pushed back */
  unsigned int        pushLen;        /* the datagram pushed back, its length */
  unsigned int        pushNum;        /* -9: the sends counted */
  int                 pushOwed;       /* a send pushed back: the next is to be it */
  unsigned char       pushDest;       /* and its seat */
  unsigned char      *old;            /* -I: its recording, [dest][length, 2][datagram] */
  unsigned int        oldN;
  unsigned long       oldUs;
  struct sockaddr_in *addr;           /* [seat], from the roster */
  unsigned long      *geEnd;          /* -B: a destination's burst ends */
  unsigned long      *geLast;         /* and when its good state was last read */
  unsigned long      *lastMem;        /* [seat] the last position folded here with it a member */
  unsigned long      *byzFirst;       /* -b 512: [seat] the position its own INITIAL to it
                                       * last went as a recover leg's at */
  struct hwAt        *hwPrev;         /* [seat] its high water at the last fold here */
  unsigned char      *geBad;
  unsigned char      *byzRow;         /* -b 2048: the rows it sent, by seat: an open table */
  struct bzLeg       *bzLeg;          /* -b 32768: its recover legs to a seat at a position */
  unsigned char      *scTag[SCENES];  /* -O E: the trains a scene's held datagram carried a fragment of */
  unsigned char      *byzOldPart;     /* -b 524288: [X] the first sign part of X's it sent past position 1 */
  unsigned int       *byzOldLen;      /* [X] its length, 0 for none yet */
  unsigned int       *byzOldPos;      /* [X] and its position */
  unsigned int       *byzOldAt;       /* [X][seat] the position it last went to that seat at */
  unsigned int       *byzOldN;        /* [X][seat] and the INITIALs there since, in turn */
  unsigned char      *byzOldIni;      /* -b 524288 at N-2: [X] the INITIAL of X's leg it sent there */
  unsigned int       *byzOldIniLen;   /* [X] its length */
  unsigned int       *byzOldIniPos;   /* [X] and its position */
  struct instRes     *res;            /* [position], Slots */
  /* -V: the executor's.  Where the thread would wait, the seat returns
   * to the executor and is entered again where it left (at) */
  struct dq          *xin[AC_SEATS];  /* -V: the datagrams on their way to it, a queue a sender, */
  struct dq          *xinT[AC_SEATS]; /* each in the order put */
  struct acCb         cb;
  struct acTest       test;
  struct wire         w;
  unsigned long       bwLast;         /* -W: the bucket's last refill */
  unsigned long       bwTokens;
  unsigned long       cpuMark;        /* -w: the thread's processor time at the last look */
  unsigned long       slowDebt;       /* -w: the sleep owed, us */
  unsigned long       wake;           /* -V: its clock to be entered again at */
  unsigned long       byzRows;        /* -b 2048: the table's slots */
  unsigned long       byzRowsIn;      /* and the rows in it */
  unsigned int        scTags[SCENES]; /* -O E: those, and the room for them */
  unsigned int        scTagCap[SCENES];
  unsigned int        bzLegs;
  unsigned int        bzWaitLeg;      /* -b 32768: the one its last hold waits on */
  int                 bzWait;         /* and what of it: 1 every other leg there whole, 2 the description held */
  int                 bzEnd;          /* -b 32768: 1 its chain ended here and no recover leg started since, 2 after */
  unsigned int        bzStarts;       /* its recover legs started at the chain's end */
  unsigned int        self;
  int                 at;             /* -V: where it left, XR_*, 0 at its start */
  int                 booted;         /* 1 in the loop, 2 at the stop: where -L's flush returns */
  unsigned int        proposed;       /* blobs agreed or let go: the next one's ordinal, less one */
  unsigned int        given;          /* the ordinal last given when asked, 0 for none */
  unsigned int        asks;           /* -u :k, -O Q:k: messages asked of seat N-1 */
  unsigned int        chains;         /* chain reports out, positions 1..Slots */
  unsigned int        endPos;         /* the position the chain ended at here, 0 for none yet */
  unsigned int        top;            /* the highest position folded here, past Slots too */
  int                 stuck;          /* quiet on its own with a report
                                       * still owed: capped, never hung */
  unsigned int        members;        /* member reports out of those positions */
  unsigned int        due;            /* member reports those positions owe */
  int                 fd;             /* the wire: one bound UDP socket, both directions */
  int                 op;             /* the operator's link: this seat's end */
  int                 sendBlocked;    /* the socket would not take a datagram: POLLOUT */
  int                 noBufs;         /* the kernel had no buffer for it: again in a ms */
  int                 ended;          /* the seat's end is reported */
  int                 resumed;        /* -Z: the pause ended and the
                                       * seat said again it has a blob */
  int                 pauseTo;        /* -Z from:fK: this seat folded K, its pause over */
  int                 thawed;         /* -Q, -5: the freeze is over */
  int                 cutHeld;        /* -x: seat N-1's cut holds until the loop ends it */
  unsigned int        cutEnd;         /* -O L: the tick it ended, 0 before */
  int                 descLift;       /* -1: seat N-1's recover descriptions pass;
                                       * at the others, the lift seen */
  unsigned int        leftAtLift;     /* -1: seat N-1's positions let go at the lift */
  unsigned char       descFrom[AC_SEATS / 8]; /* -1: the seats whose descriptions were dropped */
  unsigned int        leftSeen;       /* the positions let go said to the others */
  unsigned int        lateFrz;        /* -5: the tick seat N-1 freezes, and one more */
  unsigned int        frmTurn;        /* -O F: its loop's turns, mod m */
  unsigned int        byzSent;        /* -b 256: messages it sent, every fourth rewritten */
  unsigned int        byzShape;       /* -b 256: the shapes rewritten, in turn */
  unsigned int        byzShort;       /* -b 32: data parts cut, in turn a byte and to none */
  int                 quietDue;       /* the stop's quiet owed, the egress hook's to take */
  int                 scene;          /* -O E: a scene's receiver */
  int                 sceneBy;        /* -O E: the seat whose trace releases one */
  int                 quietLegDue;    /* -O Q:e: the quiet owed, the egress hook's to take */
  int                 poolAlt;        /* -f 13:h, :w: the second value's parts sent seat t */
  unsigned int        poolInit;       /* -f 13:i: 1 + the tick its INITIALs began to be dropped */
  unsigned int        lastOut;        /* -4 :e: the tick after the one seat 1's trace said its last
                                       * link left the window in, 0 before */
  unsigned int        byzData;        /* -b 16: data parts, in turn whole, a byte flipped, a byte short */
  unsigned int        byzEcho;        /* -b 1024: its echoes, every fourth rewritten */
  unsigned int        byzSign;        /* -b 8: its sign parts, the rewrite in turn */
  unsigned int        byzEnd;         /* -b 8: its sign parts carrying the end, every other's mark flipped */
  unsigned int        byzDesc;        /* -b 64: its descriptions, the rewrite in turn */
  unsigned int        byzNoop;        /* -b 8192: its noops' and rotations' sign parts */
  unsigned int        byzRec[AC_SEATS]; /* -b 2097152: by seat, the records of its named so far */
  unsigned int        byzNoopOwn;     /* -b 1048576: those of its own value broadcast */
  unsigned int        byzFrame;       /* -b 16384: its messages, every sixteenth rewritten */
  unsigned int        byzPad;         /* -b 131072: its echoes, every fourth padded past a shard */
  unsigned int        byzOwn;         /* -b 262144: its own value's data parts, in turn */
  unsigned int        byzLegData;     /* -b 262144: its exchange legs' data parts, in turn */
  unsigned int        sentAt;         /* -b 524288: its newest position sent under, SentAt's */
  unsigned int        pauseFrom;      /* -Z: this seat's pause's first tick, ~0u not yet */
  unsigned int        pause2From;     /* and its second's */
  int                 playedBack;     /* -O J: this seat's description renamed */
  unsigned int        saidNames;      /* -O Y: the names in saidName */
  unsigned char       saidName[SAID_NAMES][AC_HASH_MAX]; /* -O Y: those this seat said seat N-1 a description under */
  int                 resumed2;       /* and that one over */
  unsigned int        cutFrom;        /* -y: this seat's cut's first tick, ~0u not yet */
  unsigned int        endOut;         /* -y e: the seats its value of the ending link is out to */
  int                 frozeOut;       /* -Q: the others ended while it was frozen */
  int                 deadOut;        /* -x past the cap, -O S: the others ended while it was dead or stranded */
  unsigned long       thawUs;         /* -Q: when */
  unsigned long       goUs;           /* -T: the go */
  struct sockaddr_in  listen;         /* this seat's address, from the operator */
  unsigned char       genesis[AC_HASH_MAX]; /* position 1's name: -b names a record by it */
  unsigned char       lapseName[AC_HASH_MAX]; /* -o: the position of the part cut */
  unsigned char       lapseSet;
  unsigned char       lapseGo;        /* -o w: seat 1 owed nothing, held with seat 0's record by its word */
  unsigned char       descCut;        /* -4: seat 1's first description alone, cut at the asker */
  unsigned char       holdName[3][AC_HASH_MAX]; /* -8: the positions of seat 2's data parts, the third cut */
  unsigned char       holdSet;        /* -8: distinct names of seat 2's data parts seen, to 3 */
  unsigned char       holdPass;       /* -8: the hold is on: they pass */
  unsigned char       endSent[AC_SEATS]; /* -y e: to each seat, 1 that value's INITIAL, 2 its sign part */
  unsigned char       wakeAt;         /* -V: entered again once its wake is due, */
  unsigned char       wakeIn;         /* or a datagram has arrived for it, */
  unsigned char       wakeOp;         /* or its link from the operator holds a word */
};

/* -V: where processT left: entered again there */
#define XR_ROSTER     1
#define XR_GO         2
#define XR_POLL       3
#define XR_FRZ8       4
#define XR_FRZ5       5
#define XR_FRZQ       6
#define XR_STOP       7
#define XR_D          8

/* -V: a datagram on the executor's wire, h's to dest: it arrives its
 * wire time at the declared bandwidth after h's clock now, and up to
 * the jitter later, drawn, but never before one h put to dest earlier
 * (a link keeps its order).  To a seat that has freed itself it is put
 * nowhere, as a socket closed.  0 refused, as sendto's -1, errno set */
static int
execPut(
  struct hseat *h
 ,unsigned int dest
 ,const unsigned char *dg
 ,unsigned int len
){
  const struct acPar *S;
  struct hseat *d;
  struct dq *q;
  unsigned long at;

  S = &P;
  if (dest >= N || !(d = ExecSeat[dest]))
    return (1);
  at = ExecT;
  if (BwLimit)
    at += (unsigned long)((IPUDP_HDR + len) * 8e6 / BwLimit);
  if (ExecJitter)
    at += rndUniform(ExecJitter + 1);
  if (d->xinT[h->self] && at - d->xinT[h->self]->due > ~0UL / 2)
    at = d->xinT[h->self]->due;
  if (!(q = malloc(sizeof (*q) + len))) {
    errno = ENOMEM;
    return (0);
  }
  q->next = 0;
  q->due = at;
  q->seq = ExecSeq++;
  q->len = len;
  q->to = dest;
  q->scenes = 0;
  memcpy(q->b, dg, len);
  if (d->xinT[h->self])
    d->xinT[h->self]->next = q;
  else
    d->xin[h->self] = q;
  d->xinT[h->self] = q;
  return (1);
}

/* -V: what h's socket gives: of the datagrams arrived by the clock now
 * (all: every one on its way too), the first to arrive, and of those at
 * one moment the first put; -1 for none.  Its bytes to b, if any */
static long
execTake(
  struct hseat *h
 ,unsigned char *b
 ,int all
){
  const struct acPar *S;
  struct dq *q;
  struct dq *f;
  unsigned int k;
  unsigned int fk;
  long n;

  S = &P;
  for (f = 0, fk = k = 0; k < N; ++k)
    if ((q = h->xin[k]) && (all || ExecT - q->due <= ~0UL / 2)
     && (!f || q->due - f->due > ~0UL / 2 || (q->due == f->due && q->seq - f->seq > ~0UL / 2))) {
      f = q;
      fk = k;
    }
  if (!f)
    return (-1);
  if (!(h->xin[fk] = f->next))
    h->xinT[fk] = 0;
  n = f->len;
  if (b)
    memcpy(b, f->b, n);
  free(f);
  return (n);
}

/* -T: the phase in force at this seat, by its own clock from its go,
 * NLinks before the first; and the position a name names here, by this
 * seat's count, 0 for one it has not minted */
static unsigned int
linkAt(
  const struct hseat *h
 ,const unsigned char *name
 ,unsigned int *pos
){
  const struct acPar *S;
  struct timespec now;
  unsigned long ms;
  unsigned int ph;
  unsigned int k;

  S = &P;
  monoNow(&now);
  ms = (MONO(now) - h->goUs) / 1000;
  *pos = 0;
  if (!memcmp(name, h->genesis, CommitSz))
    *pos = 1;
  else
    for (k = 0; k < Slots && h->res[k].stepped; ++k)
      if (!memcmp(name, h->res[k].link, CommitSz)) {
        *pos = k + 2;
        break;
      }
  if (ms < LinkAt[0])
    return (NLinks);
  for (ph = 0; ph + 1 < NLinks && LinkAt[ph + 1] <= ms; ++ph)
    ;
  return (ph);
}

/* -Z: the seat h proposes nothing now, in its pause or its second */
#define PAUSED(h) ((h)->self != N - 1 \
 && ((PauseLen && !(h)->pauseTo && acTicks((h)->seat) >= (h)->pauseFrom && acTicks((h)->seat) - (h)->pauseFrom < PauseLen) \
  || (Pause2Len && (h)->pause2From != ~0u && !(h)->resumed2 && acTicks((h)->seat) - (h)->pause2From < Pause2Len)))

/* the seat's word that it has a blob to propose, at every chain report:
 * none past the count, none while -Z's pause lasts (said again after
 * it), and -i's seat has none */
static void
hAvail(
  struct hseat *h
){
  const struct acPar *S;

  S = &P;
  if (h->proposed >= QUOTA(h->self) || (Idle && h->self == N - 1))
    return;
  if (PAUSED(h))
    return;
  acAvailable(h->seat);
}

/* the seat's blob, asked for the position launching: the next one not
 * yet agreed, the same bytes again where a subset left it out, except
 * that -z's laggard lets an even one go and gives the next instead, the
 * caller's choice, so a seat that presented what it kept in place of
 * what it was given shows in its chain report */
static unsigned int
hPropose(
  void *ctx
 ,unsigned char *msg
 ,unsigned int max
){
  const struct acPar *S;
  struct hseat *h;

  h = ctx;
  S = &P;
  /* inside the ask the position launching is in hand: a proposal now
   * is the next one's, nothing done (ac.h) */
  if (acAvailable(h->seat) != 1) {
    pthread_mutex_lock(&FoldMu);
    ++ApiLate;
    pthread_mutex_unlock(&FoldMu);
  }
  if (h->proposed >= QUOTA(h->self) || (Idle && h->self == N - 1) || BlobLen > max
   || PAUSED(h)) {
    h->given = 0;
    return (0);
  }
  /* -O Q:k: the caller's stop from inside the ask, which is answered;
   * never at a seat already capped */
  if (QuietAsk && h->self == N - 1 && !h->ended && ++h->asks == QuietAsk) {
    pthread_mutex_lock(&FoldMu);
    QuietTaken = 1;
    QuietAt = h->chains + 1;
    pthread_mutex_unlock(&FoldMu);
    acQuiet(h->seat);
  }
  /* -u :k: the caller's error, a length past the bound, nothing written:
   * the seat proposes the noop in its place, and the blob is asked
   * again at the next launch */
  if (LongAt && h->self == N - 1 && ++h->asks == LongAt) {
    h->given = 0;
    return (max + 1);
  }
  /* -e :p: the end called inside the ask, then a message given: the seat
   * lets it go and proposes the noop carrying the end in its place, so
   * nothing it signs from the call is unmarked */
  if (EndInAsk && h->self == N - 1 && !h->w.endInAsk) {
    ++h->w.endInAsk;
    acEnd(h->seat);
    h->given = 0;
    blobFill(h->self, h->proposed + 1, msg);
    return (BlobLen);
  }
  if (Lag && h->self == N - 1 && h->given == h->proposed + 1 && !(h->given & 1) && h->proposed + 1 < QUOTA(h->self)) {
    ++h->proposed;
    ++h->w.skipped;
  }
  h->given = h->proposed + 1;
  /* -Z: a paused seat's proposal past the pause, so it fell inside the chain */
  if (PauseLen && h->self != N - 1 && h->resumed) {
    pthread_mutex_lock(&FoldMu);
    PauseAfter = 1;
    pthread_mutex_unlock(&FoldMu);
  }
  blobFill(h->self, h->given, msg);
  return (BlobLen);
}

/* the seat's end: its chain ended here and the seat stopped on its own,
 * every member of every position reported; or, under -E, where no end
 * comes, StopAt positions folded and every member of those reported,
 * the harness's stop */
static void
hEnd(
  struct hseat *h
 ,int exited
){
  const struct acPar *S;
  struct processResult *rp;
  struct acCounters c;
  unsigned int j;

  S = &P;
  if (h->ended || h->members < h->due || (exited ? !h->endPos : !StopAt || h->chains < StopAt))
    return;
  h->ended = 1;
  pthread_mutex_lock(&FoldMu);
  Ended[h->self] = 1;
  pthread_mutex_unlock(&FoldMu);
  acCounters(h->seat, &c);
  if (!(rp = calloc(1, RP_SZ)))
    return;
  rp->hdr.self = h->self;
  rp->hdr.kind = 3;
  rp->hdr.tick = acTicks(h->seat);
  rp->launched = h->top;
  rp->endPos = h->endPos;
  rp->exited = exited != 0;
  rp->unitLen = c.unitMax;
  rp->c = c;
  for (j = 0; j < N; ++j)
    acSeatCounters(h->seat, j, &rp->sc[j]);
  memcpy(rp->head, h->chains ? h->res[h->chains - 1].link : h->genesis, CommitSz);
  memcpy(rp->ir, h->res, Slots * sizeof (*h->res));
  if (!opSend(h->op, &rp, sizeof (rp)))
    free(rp);
}

static void
hChain(
  void *ctx
 ,const struct acChain *rc
){
  struct hseat *h;
  const struct acPar *S;
  struct processResult *rp;
  struct instRes *r;
  unsigned int j;

  h = ctx;
  S = &P;
  if (rc->position > h->top)
    h->top = rc->position;
  if (DescHold && h->self == N - 1 && h->descLift) {
    pthread_mutex_lock(&FoldMu);
    if (!DescFoldTick)
      DescFoldTick = acTicks(h->seat);
    pthread_mutex_unlock(&FoldMu);
  }
  /* the last link: nothing more launches here, whether or not this
   * seat's caller has called the end */
  if (rc->end && acAvailable(h->seat) != -1) {
    pthread_mutex_lock(&FoldMu);
    ++ApiLate;
    pthread_mutex_unlock(&FoldMu);
  }
  /* a signer's high water is raised on SUBSET inclusion and nowhere
   * else: at each fold it is set for exactly the signers some fold here
   * has had in its subset, at the last such position; a non-member's
   * has not moved since the last fold; and every seat's is the same at
   * its fold of the same position */
  for (j = 0; j < N; ++j) {
    struct hwAt now;
    struct hwAt *a;
    unsigned int pos;

    memset(&now, 0, sizeof (now));
    if (BIT_TST(rc->subset, j))
      h->lastMem[j] = rc->position;
    now.set = acTestHw(h->seat, j, &now.gen, &now.off, &pos, now.apex);
    if (now.set && !h->lastMem[j])
      ++h->w.hwEarly;
    else if (!now.set && h->lastMem[j])
      ++h->w.hwMissing;
    else if (now.set && pos != h->lastMem[j])
      ++h->w.hwPos;
    a = &h->hwPrev[j];
    if (!BIT_TST(rc->subset, j)
     && (now.set != a->set || now.gen != a->gen || now.off != a->off || memcmp(now.apex, a->apex, CommitSz)))
      ++h->w.hwMoved;
    /* a member raises its signer's high water, or is the value at it
     * presented again, the same offset under the same apex: the
     * signer's one signing agreed again (-f 17) */
    if (BIT_TST(rc->subset, j) && a->set && now.gen == a->gen && now.off == a->off && !memcmp(now.apex, a->apex, CommitSz))
      ++h->w.hwAgain;
    else if (BIT_TST(rc->subset, j) && a->set
     && !(now.gen > a->gen || (now.gen == a->gen && now.off > a->off)))
      ++h->w.hwStale;
    *a = now;
    if (rc->position > Slots)
      continue;
    pthread_mutex_lock(&FoldMu);
    a = &HwAt[(rc->position - 1) * N + j];
    if (!a->seen) {
      *a = now;
      a->seen = 1;
    } else if (now.set != a->set || now.gen != a->gen || now.off != a->off || memcmp(now.apex, a->apex, CommitSz))
      ++h->w.hwSplit;
    pthread_mutex_unlock(&FoldMu);
  }
  /* this seat's blob, a payload member, is agreed, and it is the one
   * this seat gave when asked */
  if (BIT_TST(rc->subset, h->self) && rc->kind[h->self] == AC_PAYLOAD) {
    unsigned char *b;
    unsigned char g[AC_HASH_MAX];

    memset(g, 0, sizeof (g));
    if (h->given && (b = malloc(BlobLen ? BlobLen : 1))) {
      blobFill(h->self, h->given, b);
      hHash(b, BlobLen, g);
      free(b);
    }
    /* -f 18: its fault's payload, the empty message in the place of the
     * one given, is the fault's, at the position it was dealt */
    if ((!h->given || memcmp(g, rc->hash + h->self * CommitSz, CommitSz))
     && !(h->test.fault == AC_FAULT_EMPTY && h->test.dealt && rc->position == h->test.dealtAt))
      ++h->w.notGiven;
    ++h->w.agreed;
    ++h->proposed;
  }
  if (rc->end)
    h->endPos = rc->position;
  if (rc->position > Slots)
    return;
  r = &h->res[rc->position - 1];
  r->launched = r->complete = r->stepped = 1;
  r->end = rc->end;
  for (j = 0; j < N; ++j)
    r->ending += BIT_TST(rc->subset, j) && rc->ending[j];
  r->cnt = rc->members;
  r->launchTick = rc->launchTick;
  r->subsetTick = rc->subsetTick;
  r->foldTick = rc->tick;
  /* -X past -x: a fold on the others' re-sends alone, this seat saying nothing */
  if (h->self == N - 1 && Cut && !CutAll && CutEgr > Cut && h->cutFrom != ~0u && rc->tick >= h->cutFrom + Cut
   && rc->tick < h->cutFrom + CutEgr)
    ++h->w.foldEgrCut;
  memcpy(r->subset, rc->subset, BITS(N));
  memcpy(r->link, rc->next, CommitSz);
  ++h->chains;
  if (NLinks) {
    unsigned int ph;
    unsigned int pos;

    if ((ph = linkAt(h, rc->prev, &pos)) < NLinks)
      ++LinkFold[h->self][ph];
  }
  pthread_mutex_lock(&FoldMu);
  Folded[h->self] = h->chains;
  {
    struct timespec now;

    monoNow(&now);
    FoldMs[h->self * Slots + rc->position - 1] = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
  }
  /* -Z fK: this seat's pause from its own fold of K, on its own ticks */
  if (PauseAtPos && rc->position == PauseAtPos && h->pauseFrom == ~0u) {
    h->pauseFrom = acTicks(h->seat);
    PauseSeen = 1;
  }
  /* -Z from:fK: this seat's pause to its own fold of K */
  if (Pause2At && rc->position == Pause2At)
    h->pause2From = acTicks(h->seat);
  if (PauseToPos && rc->position == PauseToPos)
    h->pauseTo = 1;
  pthread_mutex_unlock(&FoldMu);
  /* the caller's end, at its own count: from here every value this seat
   * signs carries it, and the chain ends at the first link more than t
   * members carry it into */
  if (rc->position == QUOTA(h->self) && h->self < Callers)
    acEnd(h->seat);
  if (!(rp = calloc(1, RP_SZ)))
    return;
  rp->hdr.self = h->self;
  rp->hdr.kind = 0;
  rp->hdr.inst = rc->position;
  rp->hdr.tick = rc->tick;
  rp->complete = rp->stepped = 1;
  rp->end = rc->end;
  rp->ceiling = rc->ceiling;
  rp->cnt = rc->members;
  memcpy(RP_SUBSET(rp), rc->subset, BITS(N));
  memcpy(RP_PROMOTED(rp), rc->promoted, N);
  memcpy(RP_ENTERED(rp), rc->entered, N);
  memcpy(RP_ROUND(rp), rc->round, N);
  memcpy(RP_ENDING(rp), rc->ending, N);
  memcpy(rp->prev, rc->prev, CommitSz);
  memcpy(rp->link, rc->next, CommitSz);
  for (j = 0; j < N; ++j) {
    if (!BIT_TST(rc->subset, j))
      continue;
    if (j != h->self)
      ++h->due;
    RP_MKIND(rp)[j] = rc->kind[j];
    memcpy(RP_HASH(rp, j), rc->hash + j * CommitSz, CommitSz);
    RP_KNOWN(rp)[j >> 3] |= 1 << (j & 7);
    r->rot += rc->kind[j] == AC_ROTATION;
    r->noop += rc->kind[j] == AC_NOOP;
    r->promo += rc->promoted[j] != 0;
  }
  rp->rot = r->rot;
  rp->noop = r->noop;
  rp->promo = r->promo;
  if (!opSend(h->op, &rp, sizeof (rp)))
    free(rp);
  hAvail(h);
  hEnd(h, 0);
}

static void
hMessage(
  void *ctx
 ,const struct acMessage *rm
){
  struct hseat *h;
  const struct acPar *S;
  struct memberResult *mr;
  unsigned int q;

  h = ctx;
  S = &P;
  /* the counters read inside a report, as the application may */
  {
    struct acCounters c;

    acCounters(h->seat, &c);
    if (c.ticks != acTicks(h->seat)) {
      pthread_mutex_lock(&FoldMu);
      ++ApiLate;
      pthread_mutex_unlock(&FoldMu);
    }
  }
  if (rm->position > Slots)
    return;
  ++h->members;
  if (!(mr = calloc(1, sizeof (*mr) + rm->len)))
    return;
  mr->hdr.self = h->self;
  mr->hdr.kind = 2;
  mr->hdr.inst = rm->position;
  mr->hdr.tick = rm->tick;
  mr->hdr.member = rm->member;
  memcpy(mr->prev, rm->prev, CommitSz);
  if (rm->hash) {
    mr->known = 1;
    mr->mkind = rm->kind;
    memcpy(mr->hash, rm->hash, CommitSz);
    memcpy(mr->value, rm->hash, CommitSz);
  }
  mr->verdict = rm->verdict;
  mr->tries = rm->tries;
  memcpy(mr->heldShares, rm->heldShares, BITS(N));
  memcpy(mr->heldShards, rm->heldShards, BITS(N));
  memcpy(mr->badShares, rm->badShares, BITS(N));
  memcpy(mr->badShards, rm->badShards, BITS(N));
  for (q = 0; q < N; ++q) {
    mr->shares += BIT_TST(rm->heldShares, q) != 0;
    mr->shards += BIT_TST(rm->heldShards, q) != 0;
  }
  mr->msgLen = rm->len;
  if (rm->len)
    memcpy(mr->msg, rm->msg, rm->len);
  if (!opSend(h->op, &mr, sizeof (mr)))
    free(mr);
  hEnd(h, 0);
}

static void
hReleased(
  void *ctx
 ,unsigned int position
 ,unsigned int tick
){
  struct hseat *h;

  h = ctx;
  if (position <= Slots)
    h->res[position - 1].endTick = tick;
}

static void
hRandom(
  void *ctx
 ,unsigned char *b
 ,unsigned int l
){
  (void)ctx;
  rndBuf(b, l);
}

static void
hTrace(
  void *ctx
 ,const char *line
){
  char out[64 + 16 * AC_SEATS + 2];
  struct hseat *h;
  const struct acPar *S;

  h = ctx;
  S = &P;
  /* -O Q: the caller's stop from inside a callback, as ac.h lets it, at
   * a leg of its own (X = S = this seat: its value broadcast's, or a
   * recover leg it leads) abandoned at its count; never at a seat
   * already capped.  Q:e leaves it to the egress hook */
  if (QuietLeg && h->self == N - 1 && !QuietTaken && !h->quietLegDue && !h->ended) {
    sprintf(out, "leg (X=%u S=%u) abandoned at its count", N - 1, N - 1);
    if (strstr(line, out)) {
      if (QuietLeg == 2)
        h->quietLegDue = 1;
      else {
        pthread_mutex_lock(&FoldMu);
        QuietTaken = 1;
        QuietAt = h->chains + 1;
        pthread_mutex_unlock(&FoldMu);
        acQuiet(h->seat);
      }
    }
  }
  /* -O E: the receiver's line releasing what its senders hold for it,
   * at the position the line names; then, at that position, the proof
   * before the position leaves the live window */
  if (h->sceneBy) {
    struct scene *sc;
    const char *ip;
    unsigned int at;

    at = (ip = strstr(line, " i=")) ? strtoul(ip + 3, 0, 10) : 0;
    pthread_mutex_lock(&FoldMu);
    for (sc = Scenes; sc < Scenes + NScenes; ++sc) {
      if (!sc->started && sc->stBy == h->self && (!sc->stAt || at == sc->stAt) && strstr(line, sc->st))
        sc->started = 1;
      if (sc->by != h->self)
        continue;
      if (sc->started && !sc->go && (!sc->evAt || at == sc->evAt) && strstr(line, sc->ev)) {
        sc->go = 1;
        sc->at = at;
      } else if (sc->go && !sc->proved && *sc->proof && at == sc->at) {
        if (strstr(line, sc->proof))
          sc->proved = 1;
        else if (strstr(line, "leaves the live window"))
          sc->proved = 2;
      }
    }
    pthread_mutex_unlock(&FoldMu);
  }
  /* -o w: at seat 0, seat 1's own word that it is owed nothing held
   * with the record of the position whose part is held back, the trace
   * of its word alone: the part's release */
  if (LapseWord && !h->self && !h->lapseGo && h->lapseSet && strstr(line, " 1 owed nothing, held with the record: its word")) {
    const char *ip;
    unsigned int pos;

    linkAt(h, h->lapseName, &pos);
    if ((ip = strstr(line, " i=")) && pos && strtoul(ip + 3, 0, 10) == pos)
      h->lapseGo = 1;
  }
  /* -U r: the exchange cut ends as seat N-1's first position goes to
   * the retention */
  if (CutUnitRec && h->self == N - 1 && CutUnit == ~0u && strstr(line, "leaves the live window: its record to the retention"))
    CutUnit = acTicks(h->seat) >= h->cutFrom ? acTicks(h->seat) - h->cutFrom : 0;
  /* -f 13:i: seat t's unit refused as a second apex with no (initial, v) */
  if (PoolInit && h->self == MaxByz && strstr(line, "refused unchecked: a second apex with no (initial, v) held"))
    ++h->w.poolNoInit;
  /* -4 :e: seat 1's last link out of its live window, by its trace */
  if (NoDescEnd && h->self == 1 && !h->lastOut && strstr(line, "the last link gone from the live window"))
    h->lastOut = 1 + acTicks(h->seat);
  if (!Trace)
    return;
  sprintf(out, "%s\n", line);
  fputs(out, stdout);                 /* one write, so the threads' lines do not interleave */
}

/* the harness's adversary at the seat's egress: the cut (-x, -X, -Y,
 * -y), the censor (-C), the hold (-6) and -f 12's INITIAL kept from seat 0,
 * on the message, before the framer; and the
 * Byzantine row sender (-b), who rewrites the tag the framer then
 * authenticates as this seat's word */
static int
hEgress(
  void *ctx
 ,unsigned int inst
 ,unsigned char dest
 ,unsigned char *tag
 ,unsigned char *payload
 ,unsigned int len
){
  struct hseat *h;
  const struct acPar *S;
  unsigned int ticks;

  h = ctx;
  S = &P;
  ticks = acTicks(h->seat);
  h->test.noMac = 0;
  /* -b 524288: what the adversary sees of where each seat is */
  if ((Byz & 524288) && inst > h->sentAt) {
    h->sentAt = inst;
    pthread_mutex_lock(&FoldMu);
    SentAt[h->self] = inst;
    pthread_mutex_unlock(&FoldMu);
  }
  /* -f 13:h: at the second value's position, the dealer's first row to
   * seat t is that value's sign part (the fault deals it so); every
   * row of the position to seat t after it dropped, so seat t holds
   * that part at its own leaf, never replaced, and takes the first
   * value from the others */
  if (PoolHold && h->self == N - 1 && dest == MaxByz && h->test.dealt && inst == h->test.dealtAt
   && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && tag[AC_TAG_BA] == N - 1) {
    if (h->poolAlt < PoolHold && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)
      ++h->poolAlt;
    else {
      ++h->w.poolHeld;
      ++h->w.cut;
      if (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)
        ++h->w.cutUnit;
      return (-1);
    }
  }
  /* -f 13:i: past the second value's sign part, the dealer's INITIALs
   * to seat t at that position dropped for four ticks from the next:
   * the first value's unit, sent beside the first of them, lands where
   * seat t holds the second's part and no (initial, v), a second apex
   * refused at once */
  if (PoolInit && h->self == N - 1 && dest == MaxByz && h->test.dealt && inst == h->test.dealtAt
   && (!h->poolInit || ticks - (h->poolInit - 1) < 4)
   && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && tag[AC_TAG_BA] == N - 1 && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL) {
    if (!h->poolInit)
      h->poolInit = ticks + 1;
    ++h->w.cut;
    return (-1);
  }
  /* -4: seat 1's first description alone to the asker, dropped at its
   * own egress, so the seat holds nothing in hand for it, the asker
   * asks again and the record says it again */
  if (NoDesc && h->self == 1 && dest == NoDescAsk && (!h->descCut || (NoDescEnd && (!h->lastOut || acTicks(h->seat) < h->lastOut))) && h->lapseSet
   && !memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz)
   && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
    h->descCut = 1;
    ++h->w.cut;
    return (-1);
  }
  /* -4 :e: and past the cut, the description still owed said */
  if (NoDescEnd && h->self == 1 && dest == NoDescAsk && h->lastOut && h->lapseSet
   && !memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz)
   && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC)
    ++h->w.descPast;
  /* the stop's quiet, inside the send: the message in hand still goes */
  if (h->quietDue) {
    h->quietDue = 0;
    acQuiet(h->seat);
  }
  /* -O Q:e: seat N-1's, the same way, before the stop */
  if (h->quietLegDue) {
    h->quietLegDue = 0;
    if (!h->ended) {
      pthread_mutex_lock(&FoldMu);
      QuietTaken = 1;
      QuietAt = h->chains + 1;
      pthread_mutex_unlock(&FoldMu);
      acQuiet(h->seat);
    }
  }
  /* -f 13: what the seats say of the dealer's value broadcast at the
   * position of its second value, before any cut */
  if (Fault == AC_FAULT_POOLS && dest < N && tag[AC_TAG_BA] == N - 1) {
    pthread_mutex_lock(&FoldMu);
    if (h->self == N - 1 && !PoolAt && h->test.dealt && inst == h->test.dealtAt && dest < MaxByz
     && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL && len >= CommitSz) {
      memcpy(PoolV, payload, CommitSz);
      PoolAt = inst;
    } else if (h->self < N - 1 && PoolAt && inst == PoolAt) {
      if (AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && (AC_TAG_KIND(tag[0]) == BRACHA87_ECHO || AC_TAG_KIND(tag[0]) == BRACHA87_READY)
       && len >= CommitSz && !memcmp(payload, PoolV, CommitSz))
        ++h->w.poolEcho;
      if (AC_TAG_CLASS(tag[0]) == AC_CLS_LEG && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL && tag[AC_TAG_INIT] == h->self) {
        if (len >= CommitSz && !memcmp(payload, PoolV, CommitSz))
          ++h->w.poolEcho;              /* an exchange of the second value */
        else
          ++h->w.poolLeg;
      }
    }
    pthread_mutex_unlock(&FoldMu);
  }
  /* -T: the link to dest, as the phase in force carries it; what the
   * seat put, carried or dropped, counted by the phase */
  if (NLinks && dest < N) {
    unsigned int ph;
    unsigned int pos;

    ph = linkAt(h, tag + AC_TAG_NAME, &pos);
    if (ph < NLinks) {
      if (pos && (!LinkPos[h->self][ph][0] || pos < LinkPos[h->self][ph][0]))
        LinkPos[h->self][ph][0] = pos;
      if (pos > LinkPos[h->self][ph][1])
        LinkPos[h->self][ph][1] = pos;
    }
    if (ph == NLinks || !LinkOk[ph][h->self * 10 + dest]) {
      if (ph < NLinks)
        ++LinkCut[h->self][ph][dest][AC_TAG_CLASS(tag[0]) * 4 + AC_TAG_KIND(tag[0])];
      ++h->w.cut;
      if (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)
        ++h->w.cutUnit;
      return (-1);
    }
    ++LinkPut[h->self][ph][dest][AC_TAG_CLASS(tag[0]) * 4 + AC_TAG_KIND(tag[0])];
    if (!inst)
      ++LinkRec[h->self][ph][dest][AC_TAG_CLASS(tag[0]) * 4 + AC_TAG_KIND(tag[0])];
  }
  /* -1: the recover legs' talk with seat N-1, split at the lift */
  if (DescHold && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && (h->self == N - 1 || dest == N - 1)) {
    int lift;

    pthread_mutex_lock(&FoldMu);
    lift = !DescLift ? 0 : DescNamed && !memcmp(DescName, tag + AC_TAG_NAME, CommitSz) ? 1 : 2;
    pthread_mutex_unlock(&FoldMu);
    if (lift && !h->descLift && h->self != N - 1) {
      struct acCounters lc;

      h->descLift = 1;
      acCounters(h->seat, &lc);
      h->w.startsAtLift = lc.recoverStarts;
    }
    ++h->w.rcvSaid[lift][AC_TAG_KIND(tag[0])];
    h->w.rcvBytes[lift][AC_TAG_KIND(tag[0])] += len;
  }
  /* -O J: the network's recording of a position let go, its name seat
   * N-1's no more: T seats' descriptions alike under one name, each once,
   * here renamed as they go, since a name this seat never had is the same
   * to it */
  if (PlayBack && dest == N - 1 && h->self < Threshold && !h->playedBack && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV
   && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
    pthread_mutex_lock(&FoldMu);
    if (BackMs) {
      h->playedBack = 1;
      ++PlayedBack;
      memcpy(tag + AC_TAG_NAME, h->genesis, CommitSz);
      tag[AC_TAG_NAME] ^= 0xa5;
    }
    pthread_mutex_unlock(&FoldMu);
  }
  /* -O Y: past seat N-1's return a seat's first description to it under
   * a name goes as it is, and each under that name again fails its proof:
   * what anyone off the chain can say of one it overheard */
  if (SayFalse) {
    h->test.badMac = 0;
    if (dest == N - 1 && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV
     && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
      pthread_mutex_lock(&FoldMu);
      if (BackMs) {
        unsigned int i;

        for (i = 0; i < h->saidNames && memcmp(h->saidName[i], tag + AC_TAG_NAME, CommitSz); ++i);
        if (i < h->saidNames)
          h->test.badMac = 1;
        else if (i < SAID_NAMES)
          memcpy(h->saidName[h->saidNames++], tag + AC_TAG_NAME, CommitSz);
      }
      pthread_mutex_unlock(&FoldMu);
    }
  }
  if (Byz && h->self == BzSeat) {
    /* bit 65536: a noop of X's from a later position, kept as it goes on
     * a leg; then on its recover leg of X to seat N-1 at position 1,
     * where seat N-1 has no high water yet and that noop is X's
     * signature under the key it judges by, the noop first in the
     * place of the leg's sign part, the leg's INITIAL once seat N-1
     * holds it, the rest once the INITIAL is fed: the leg's part under
     * its (initial, v) then replaces the one held under another apex */
    if (Byz & 65536) {
      const struct seenAt *sa;
      unsigned int x;
      int unit;
      int open;

      x = tag[AC_TAG_BA];
      if (!RelPart && (!(RelPart = calloc(N, SigLen + 1)) || !(RelLen = calloc(N, sizeof (*RelLen))))) {
        free(RelPart);
        RelPart = 0;
      }
      if (RelPart && x < N && x != BzSeat && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN
       && (AC_TAG_CLASS(tag[0]) == AC_CLS_LEG || AC_TAG_CLASS(tag[0]) == AC_CLS_RCV)
       && memcmp(tag + AC_TAG_NAME, h->genesis, CommitSz) && (len == SigLen || len == SigLen + 1) && !RelLen[x]) {
        memcpy(RelPart + x * (SigLen + 1), payload, len);
        RelLen[x] = len;
      }
      if (RelPart && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && dest == N - 1 && x < N && x != BzSeat
       && !memcmp(tag + AC_TAG_NAME, h->genesis, CommitSz)
       && (RelX ? RelX == x + 1 : RelLen[x] != 0 && (!RelWant || RelWant == x + 1))) {
        pthread_mutex_lock(&FoldMu);
        if (!RelX && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN) {
          RelX = x + 1;
          pthread_mutex_unlock(&FoldMu);
          memcpy(payload, RelPart + x * (SigLen + 1), RelLen[x]);
          ++h->w.byz;
          return (RelLen[x]);
        }
        for (sa = Seen; sa < Seen + Seens && (sa->seat != N - 1 || memcmp(sa->name, h->genesis, CommitSz)); ++sa)
          ;
        unit = RelX && sa < Seen + Seens && (sa->unit[x >> 3] >> (x & 7) & 1);
        open = unit && (sa->opened[x >> 3] >> (x & 7) & 1);
        pthread_mutex_unlock(&FoldMu);
        if (!unit || (!open && AC_TAG_KIND(tag[0]) != BRACHA87_INITIAL)) {
          ++h->w.byz;
          return (-1);
        }
      }
    }
    /* bit 524288: the first sign part of X's it sends past position 1
     * kept, X's on its exchange leg, its own on its value broadcast; two
     * positions on and after, X a member of the position before, every
     * other INITIAL of that leg or broadcast to a seat not X goes as that
     * part, the first among them once that seat has sent under the
     * position (the harness's view of it: the adversary's) and the ones
     * before withheld, where a seat that has folded the
     * position before holds X's high water past its offset and, with
     * nothing yet for it to be under, refuses it there.  At N-2 (-2),
     * beside the dealer that never rotates, its exchange legs alone: the
     * INITIAL it sent beside that part kept too, and in turn that
     * INITIAL, under the position's name, then the part, its own parts
     * of that leg withheld, so a seat that has not yet accepted X's
     * value opens the leg under the old one, the part is under it, and
     * the high water refuses it */
    if ((Byz & 524288) && dest < N && (AC_TAG_CLASS(tag[0]) == AC_CLS_LEG || AC_TAG_CLASS(tag[0]) == AC_CLS_DIST)) {
      unsigned int x;
      unsigned int k;
      unsigned int pos;
      unsigned int at;
      unsigned int turn;

      x = tag[AC_TAG_BA];
      pthread_mutex_lock(&FoldMu);
      at = SentAt[dest];                /* the receiver live at the position: the adversary sees it */
      pthread_mutex_unlock(&FoldMu);
      for (pos = 0, k = 0; k < Slots && h->res[k].stepped; ++k)
        if (!memcmp(tag + AC_TAG_NAME, h->res[k].link, CommitSz)) {
          pos = k + 2;
          break;
        }
      if (!h->byzOldPart && (!(h->byzOldPart = malloc(N * PartMax)) || !(h->byzOldLen = calloc(N, sizeof (*h->byzOldLen)))
                             || !(h->byzOldPos = calloc(N, sizeof (*h->byzOldPos)))
                             || !(h->byzOldAt = calloc(N * N, sizeof (*h->byzOldAt)))
                             || !(h->byzOldN = calloc(N * N, sizeof (*h->byzOldN)))
                             || !(h->byzOldIni = malloc(N * PartMax))
                             || !(h->byzOldIniLen = calloc(N, sizeof (*h->byzOldIniLen)))
                             || !(h->byzOldIniPos = calloc(N, sizeof (*h->byzOldIniPos))))) {
        free(h->byzOldPart);
        free(h->byzOldLen);
        free(h->byzOldPos);
        free(h->byzOldAt);
        free(h->byzOldN);
        free(h->byzOldIni);
        free(h->byzOldIniLen);
        free(h->byzOldIniPos);
        h->byzOldPart = h->byzOldIni = 0;
        h->byzOldLen = h->byzOldPos = h->byzOldAt = h->byzOldN = h->byzOldIniLen = h->byzOldIniPos = 0;
      }
      if (h->byzOldPart && pos && x < N && (AC_TAG_CLASS(tag[0]) == AC_CLS_DIST) == (x == BzSeat)
       && (BzSeat == N - 1 || x != BzSeat)) {
        if (!h->byzOldLen[x]) {
          if (BzSeat != N - 1 && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL && len && len <= PartMax) {
            memcpy(h->byzOldIni + x * PartMax, payload, len);
            h->byzOldIniLen[x] = len;
            h->byzOldIniPos[x] = pos;
          } else if (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN && len && len <= PartMax
                  && (BzSeat == N - 1 || h->byzOldIniPos[x] == pos)) {
            memcpy(h->byzOldPart + x * PartMax, payload, len);
            h->byzOldLen[x] = len;
            h->byzOldPos[x] = pos;
          }
        } else if (BzSeat != N - 1 && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && dest != x && pos >= h->byzOldPos[x] + 2
                && (h->res[pos - 2].subset[x >> 3] >> (x & 7) & 1)) {
          ++h->w.byz;                   /* its own parts of that leg withheld: the replay alone goes */
          return (-1);
        } else if (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL && dest != x && pos >= h->byzOldPos[x] + 2
                && (h->res[pos - 2].subset[x >> 3] >> (x & 7) & 1)) {
          if (at < pos) {
            ++h->w.byz;                 /* withheld until that seat is there */
            return (-1);
          }
          if (h->byzOldAt[x * N + dest] != pos) {
            h->byzOldAt[x * N + dest] = pos;
            h->byzOldN[x * N + dest] = 0;
          }
          turn = h->byzOldN[x * N + dest]++ & 1;
          if (BzSeat != N - 1 && !turn) {
            memcpy(payload, h->byzOldIni + x * PartMax, h->byzOldIniLen[x]);
            ++h->w.byz;
            return (h->byzOldIniLen[x]);
          }
          if (BzSeat != N - 1 || !turn) {
            tag[0] = AC_TAG_BYTE(AC_TAG_CLASS(tag[0]), BRACHA87_BESIDE, AC_PART_SIGN);
            memcpy(payload, h->byzOldPart + x * PartMax, h->byzOldLen[x]);
            ++h->w.byz;
            ++h->w.byzOld;
            return (h->byzOldLen[x]);
          }
        }
      }
    }
    /* bit 1: no annotation on an ECHO or a READY -- bit 6 of an ECHO,
     * bits 6-7 of a READY and, outside class 0 where bit 2 is the BA
     * value, its HOLDING in bit 2: this seat holds nothing, has
     * accepted nothing, has heard nothing */
    if ((Byz & 1) && AC_TAG_KIND(tag[0]) == BRACHA87_ECHO) {
      tag[0] &= 0xbf;
      ++h->w.byz;
    }
    if ((Byz & 1) && AC_TAG_KIND(tag[0]) == BRACHA87_READY) {
      tag[0] &= AC_TAG_CLASS(tag[0]) ? 0x3b : 0x3f;
      ++h->w.byz;
    }
    /* bit 2: an agreement row under a name nobody minted, a fresh one
     * at every re-send */
    if ((Byz & 2) && AC_TAG_CLASS(tag[0]) == AC_CLS_ACS) {
      rndBuf(tag + AC_TAG_NAME, CommitSz);
      ++h->w.byz;
    }
    /* bit 4194304: its descriptions to seat N-1 under one name nobody
     * mints, so that seat holds one for the chain's life */
    if ((Byz & 4194304) && dest == N - 1 && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV
     && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
      memcpy(tag + AC_TAG_NAME, h->genesis, CommitSz);
      tag[AC_TAG_NAME] ^= 0x5a;
      ++h->w.byz;
      pthread_mutex_lock(&FoldMu);
      ++ByzJunk;
      pthread_mutex_unlock(&FoldMu);
    }
    /* bit 2097152: silent but for its agreement rows, and those, once
     * half the run's positions are records at dest, under each of them
     * in turn, oldest first, one a row: every one past the name before
     * it, so none refused on its own word */
    if ((Byz & 2097152) && dest < N) {
      unsigned int left;

      pthread_mutex_lock(&FoldMu);
      left = Left[dest];
      pthread_mutex_unlock(&FoldMu);
      ++h->w.byz;
      if (AC_TAG_CLASS(tag[0]) != AC_CLS_ACS || left < Count / 2 || h->byzRec[dest] >= left
       || (h->byzRec[dest] && !h->res[h->byzRec[dest] - 1].stepped))
        return (-1);
      memcpy(tag + AC_TAG_NAME, h->byzRec[dest] ? h->res[h->byzRec[dest] - 1].link : h->genesis, CommitSz);
      ++h->byzRec[dest];
    }
    /* bit 4: its own value broadcast's INITIAL under position 1's name */
    if ((Byz & 4) && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL
     && tag[AC_TAG_BA] == h->self) {
      memcpy(tag + AC_TAG_NAME, h->genesis, CommitSz);
      ++h->w.byz;
    }
    /* bit 1048576: on its own value broadcast, every other sign part of
     * its noop or rotation sent as a data part of a byte or two in turn,
     * so where a seat holds the position's record, a data part of a
     * member the record holds as one with none lands there */
    if ((Byz & 1048576) && dest < N && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE
     && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN && len && len != UnitFixed && h->byzNoopOwn++ & 1) {
      tag[0] = (tag[0] & ~0x0c) | AC_PART_DATA << 2;
      len = 1 + (h->byzNoopOwn >> 1 & 1);
      ++h->w.byz;
    }
    /* bits 8, 16, 32: hostile bytes in the exchange parts it forwards,
     * on its legs and its recover legs, under its own key: a byte of
     * the sign part -- in turn any byte and the first of its signature,
     * the count its structure is read from -- of the data part, or a
     * unit's part a byte short; 64: the description beside its recover
     * legs, in turn a byte of it, the bitmap's bits past N set, a
     * member's bit flipped and a member left out with its hash, where
     * more than N - t are in, so the description is whole but names
     * another subset; 8192: every other sign part of a noop or a
     * rotation, which carries no data part, sent as a data part of a
     * byte or two in turn, so a seat holds a shard ahead of the sign
     * part or past it, or a second ahead of it unlike the first */
    if ((Byz & 8312) && AC_TAG_CLASS(tag[0]) >= AC_CLS_LEG && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && len) {
      if ((Byz & 8192) && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN && len != UnitFixed && h->byzNoop++ & 1) {
        tag[0] = (tag[0] & ~0x0c) | AC_PART_DATA << 2;
        len = 1 + (h->byzNoop >> 1 & 1);
        ++h->w.byz;
      } else if ((Byz & 8) && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN
              && (len == SigLen + 1 || len == SignSz + SigLen + 1) && !(h->byzEnd++ & 1)) {
        payload[len - 1] ^= 1;          /* the end's shape, its mark not the end's */
        ++h->w.byz;
      } else if ((Byz & 8) && AC_TAG_VALUE(tag[0]) == AC_PART_SIGN) {
        unsigned char *g;

        g = payload + (len == UnitFixed ? 3 * CommitSz : len >= SignSz + SigLen ? SignSz : 0);
        switch (h->byzSign++ % 3) {
        case 1:
          g[0] ^= 1;
          break;
        case 2:
          if (g[0]) {                   /* a level past the offset's width: the size
                                         * as before, no offset */
            g[1] = 0xff;
            break;
          }
          /* FALLTHROUGH */
        default:
          payload[rndUniform(len)] ^= 1;
          break;
        }
        ++h->w.byz;
      }
      if ((Byz & 16) && AC_TAG_VALUE(tag[0]) == AC_PART_DATA && h->byzData++ % 3) {
        if (h->byzData % 3 == 2 || len < 2)
          payload[rndUniform(len)] ^= 1;
        else
          --len;
        ++h->w.byz;
      }
      if ((Byz & 32) && AC_TAG_VALUE(tag[0]) != AC_PART_DESC && len > 1) {
        if (AC_TAG_VALUE(tag[0]) != AC_PART_DATA || !(h->byzShort++ % 3))
          --len;
        else if (h->byzShort % 3 == 2)
          len = 0;
        else
          --len;
        ++h->w.byz;
      }
      if ((Byz & 64) && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
        /* the forms in turn, the two the description alone refuses
         * first (bits past n, then past the most it holds): a seat
         * holds one description a sender at a position and reads the
         * rest as its copies, so a returner meets those two before it
         * holds one */
        static const unsigned char form[] = { 1, 4, 2, 3, 0 };
        unsigned int m;
        unsigned int c;

        for (c = m = 0; m < N; ++m)
          if (payload[m >> 3] & 1 << (m & 7))
            ++c;
        switch (form[h->byzDesc++ % (sizeof (form) / sizeof (form[0]))]) {
        case 4:
          /* past the most a description holds: every bit and every
           * value, and a byte more (the message's room, ac.c) */
          memset(payload + len, 0, BITS(N) + N * CommitSz + 1 - len);
          len = BITS(N) + N * CommitSz + 1;
          break;
        case 1:
          if (N & 7) {
            payload[BITS(N) - 1] |= 0xff << (N & 7) & 0xff;
            break;
          }
          goto descByte;
        case 2:
          payload[0] ^= 1;
          break;
        case 3:
          if (c > N - MaxByz && len == BITS(N) + c * CommitSz) {
            for (m = N; !(payload[(m - 1) >> 3] & 1 << ((m - 1) & 7)); --m);
            payload[(m - 1) >> 3] &= ~(1 << ((m - 1) & 7));
            len -= CommitSz;
            break;
          }
          /* FALLTHROUGH */
        default:
        descByte:
          payload[rndUniform(len)] ^= 1;
          break;
        }
        ++h->w.byz;
      }
    }
    /* bit 1024: every fourth ECHO it sends of an agreement, and every
     * ECHO of a value broadcast, a row of a broadcast of the receiver's
     * own it may not have begun: the agreement's at the round ceiling;
     * and in turn the exchange leg of this seat's value with the
     * receiver its initiator, which under 512, its value delivered
     * nowhere, no seat opens, and the receiver's own value broadcast,
     * which a laggard (-z) holds while every echo to it is re-sent */
    if ((Byz & 1024) && dest < N && AC_TAG_KIND(tag[0]) == BRACHA87_ECHO
     && (AC_TAG_CLASS(tag[0]) == AC_CLS_ACS ? !(h->byzEcho++ & 3) : AC_TAG_CLASS(tag[0]) == AC_CLS_DIST)) {
      if (AC_TAG_CLASS(tag[0]) == AC_CLS_ACS)
        tag[AC_TAG_ROUND] = Rounds;
      else if (h->byzEcho++ & 1) {
        tag[0] = (tag[0] & 0xcf) | AC_CLS_LEG << 4;
        tag[AC_TAG_BA] = h->self;
      } else
        tag[AC_TAG_BA] = dest;
      tag[AC_TAG_INIT] = dest;
      ++h->w.byz;
    }
    /* bit 512: every row it sends of a value broadcast, a leg or a
     * recover leg under a value a bit off, beside the units it holds;
     * its own value's INITIAL to a seat, the first time at a position,
     * a recover leg's INITIAL of that value to the seat instead, under
     * position 1's name, so the own INITIAL the seat hears follows the
     * parts, and the recover leg is one no row of the seat's asked for:
     * at a live position 1 or at its record */
    if ((Byz & 512) && AC_TAG_CLASS(tag[0]) != AC_CLS_ACS && AC_TAG_KIND(tag[0]) != BRACHA87_BESIDE
     && len == CommitSz) {
      if (AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL && dest < N
       && h->byzFirst[dest] != inst) {
        h->byzFirst[dest] = inst;
        tag[0] = AC_TAG_BYTE(AC_CLS_RCV, BRACHA87_INITIAL, 0);
        tag[AC_TAG_ROUND] = dest;
        memcpy(tag + AC_TAG_NAME, h->genesis, CommitSz);
      }
      payload[0] ^= 1;
      ++h->w.byz;
    }
    /* bit 256: every fourth message but a unit's part, which the
     * reconciliation counts as sent, under a tag of a shape no correct
     * seat sends, each check of the parse in turn: a member past N, an
     * annotation on an INITIAL, an ECHO marked as a READY; per class a
     * field out of its range, and an INITIAL from a seat that does not
     * initiate it, the rest of the tag as that class needs */
    if ((Byz & 256) && dest < N && AC_TAG_KIND(tag[0]) != BRACHA87_BESIDE && !(h->byzSent++ & 3)) {
      unsigned char c;
      unsigned int shape;

      const unsigned char *row;
      unsigned int code[8];

      c = AC_TAG_CLASS(tag[0]);
      shape = h->byzShape % (11 + sizeof (ByzShapes) / sizeof (ByzShapes[0]));
      row = shape >= 11 ? ByzShapes[shape - 11] : 0;
      /* a table row's seats: two others than the sender and the
       * destination, so N of 4 or more; a round past the ceiling, so a
       * ceiling under 255 */
      code[0] = h->self;
      code[1] = dest;
      for (code[2] = 0; code[2] == h->self || code[2] == dest; ++code[2])
        ;
      for (code[3] = code[2] + 1; code[3] == h->self || code[3] == dest; ++code[3])
        ;
      code[4] = N;
      code[5] = Rounds + 1;
      code[6] = 1;
      code[7] = 0;
      if (row && (code[3] >= N || (row[6] == 5 && Rounds >= 255)))
        ++h->byzShape;                  /* not for this run: the next */
      else if (row ? !row[7] || len >= CommitSz : shape == 6 || shape == 8 || shape == 10 ? len >= CommitSz && c != AC_CLS_ACS : 1) {
        switch (row ? 11 : shape) {
        case 0:
          tag[AC_TAG_BA] = N;
          break;
        case 1:
          tag[0] = (tag[0] & 0x3c) | BRACHA87_INITIAL | 1 << 6;
          break;
        case 2:
          tag[0] = (tag[0] & 0x3c) | BRACHA87_ECHO | 2 << 6;
          break;
        case 3:
          tag[0] &= 0xcf;
          tag[AC_TAG_ROUND] = 0;
          break;
        case 4:
          tag[0] = AC_TAG_BYTE(AC_CLS_ACS, BRACHA87_INITIAL, 0);
          tag[AC_TAG_ROUND] = 1;
          tag[AC_TAG_INIT] = (h->self + 1) % N;
          len = 0;
          break;
        case 5:
          tag[0] = (tag[0] & 0xcf) | AC_CLS_DIST << 4;
          tag[AC_TAG_ROUND] = 1;
          break;
        case 6:
          tag[0] = AC_TAG_BYTE(AC_CLS_DIST, BRACHA87_INITIAL, 0);
          tag[AC_TAG_ROUND] = 0;
          tag[AC_TAG_BA] = tag[AC_TAG_INIT] = (h->self + 1) % N;
          len = CommitSz;
          break;
        case 7:
          tag[0] = (tag[0] & 0xcf) | AC_CLS_LEG << 4;
          tag[AC_TAG_ROUND] = 0;
          tag[AC_TAG_INIT] = tag[AC_TAG_BA];
          break;
        case 8:
          tag[0] = AC_TAG_BYTE(AC_CLS_LEG, BRACHA87_INITIAL, 0);
          tag[AC_TAG_ROUND] = 0;
          tag[AC_TAG_INIT] = (h->self + 1) % N;
          tag[AC_TAG_BA] = (h->self + 2) % N;
          len = CommitSz;
          break;
        case 9:
          tag[0] = (tag[0] & 0xcf) | AC_CLS_RCV << 4;
          tag[AC_TAG_ROUND] = N;
          break;
        case 10:
          tag[0] = AC_TAG_BYTE(AC_CLS_RCV, BRACHA87_INITIAL, 0);
          tag[AC_TAG_ROUND] = h->self;
          tag[AC_TAG_INIT] = tag[AC_TAG_BA] = dest;
          len = CommitSz;
          break;
        default:
          tag[0] = AC_TAG_BYTE(row[0], row[1], row[2]) | row[3] << AC_TAG_ANN_SHIFT;
          tag[AC_TAG_BA] = code[row[4]];
          tag[AC_TAG_INIT] = code[row[5]];
          tag[AC_TAG_ROUND] = code[row[6]];
          len = !row[7] ? 0 : row[7] == 1 ? CommitSz - 1 : CommitSz;
          break;
        }
        ++h->byzShape;
        ++h->w.byz;
        {
          unsigned char *bt;
          unsigned char *grown;

          pthread_mutex_lock(&FoldMu);
          for (bt = ByzTag; bt < ByzTag + ByzTags * BYZTAG_SZ
               && (bt[0] != dest || bt[2] != (len >> 8 & 0xff) || bt[3] != (len & 0xff)
                || memcmp(bt + 4, tag, AC_TAG_SIZE(CommitSz))); bt += BYZTAG_SZ)
            ;
          if (bt == ByzTag + ByzTags * BYZTAG_SZ && (grown = realloc(ByzTag, (ByzTags + 1) * BYZTAG_SZ))) {
            ByzTag = grown;
            bt = ByzTag + ByzTags++ * BYZTAG_SZ;
            bt[0] = dest;
            bt[1] = row ? row[8] : shape == 4 || shape == 6 || shape == 8 || shape == 10;
            bt[2] = len >> 8 & 0xff;
            bt[3] = len & 0xff;
            memcpy(bt + 4, tag, AC_TAG_SIZE(CommitSz));
          }
          pthread_mutex_unlock(&FoldMu);
        }
      }
    }
    /* bit 262144: every other data part of its own value broadcast a
     * byte short, in turn a byte flipped, and every other one it
     * forwards on its exchange legs a byte short, so a re-send lands
     * where the seat holds the unit already, under another shard */
    if ((Byz & 262144) && dest < N && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DATA && len > 1
     && (AC_TAG_CLASS(tag[0]) == AC_CLS_DIST ? h->byzOwn++ & 1 : AC_TAG_CLASS(tag[0]) == AC_CLS_LEG && h->byzLegData++ & 1)) {
      if (AC_TAG_CLASS(tag[0]) == AC_CLS_LEG || h->byzOwn & 2)
        --len;
      else
        payload[rndUniform(len)] ^= 1;
      ++h->w.byz;
    }
    /* bit 131072: every fourth echo it sends padded to two shards, so a
     * train of a row, refused as malformed where it lands, can be lost
     * as a unit's can (-L :n) */
    if ((Byz & 131072) && dest < N && AC_TAG_KIND(tag[0]) == BRACHA87_ECHO && 2 * Shard <= PartMax
     && !(h->byzPad++ & 3)) {
      memset(payload + len, 0, 2 * Shard - len);
      len = 2 * Shard;
      ++h->w.byz;
    }
    /* bit 16384: every sixteenth message it sends a seat goes, in turn,
     * under the receiver's own index as its sender, under a sender past
     * N, and, where it has a payload, as its first byte, or as none,
     * with no HMAC: datagrams the gate refuses from the sender it names,
     * before a key is read, and a message the gate passes that is
     * shorter than its own proof */
    if ((Byz & 16384) && dest < N && !(h->byzFrame++ & 15)) {
      switch (h->byzFrame >> 4 & 3) {
      case 1:
        if (N < 256) {
          tag[AC_TAG_SENDER] = N;
          break;
        }
        /* FALLTHROUGH */
      case 0:
        tag[AC_TAG_SENDER] = dest;
        break;
      default:
        if (len) {
          h->test.noMac = 1;
          len = h->byzFrame >> 6 & 1;   /* in turn a byte or none, never a loss notice's */
        } else
          tag[AC_TAG_SENDER] = dest;
        break;
      }
      ++h->w.byz;
    }
  }
  /* -a: the dealer's accomplice holds a leaf of the dealer's and sends
   * its exchange parts, on its legs and its recover legs, to seat 0
   * alone: a recipient forwards or withholds its parts */
  if (Accomplice && h->self == N - 2 && dest && AC_TAG_CLASS(tag[0]) >= AC_CLS_LEG
   && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) != AC_PART_DESC) {
    ++h->w.withheld;
    return (-1);
  }
  if (CutEgr && (CutAll || h->self == N - 1) && ticks >= h->cutFrom
   && (ticks - h->cutFrom < CutEgr || (h->cutHeld && CutEgr == Cut))) {
    ++h->w.cut;
    if (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)
      ++h->w.cutUnit;
    return (-1);
  }
  /* -y e: seat N-1's cut begins once the framer holds its own value of
   * the ending link, the INITIAL and the sign part, for every other
   * seat, so the others may hold it in that link's subset while seat
   * N-1 hears nothing of its agreement.  The link is past the end's
   * call, a noop, its unit the one sign part */
  if (CutAtEnd && h->self == N - 1 && h->cutFrom == ~0u && dest < N && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST
   && tag[AC_TAG_BA] == h->self
   && (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL || AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)) {
    unsigned int pos;
    int bit;

    linkAt(h, tag + AC_TAG_NAME, &pos);
    if (!pos)
      pos = h->top + 1;
    bit = AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL ? 1 : 2;
    if (pos == QUOTA(h->self) + 1 && !(h->endSent[dest] & bit)
     && (h->endSent[dest] |= bit) == 3 && ++h->endOut == N - 1)
      CutFrom = h->cutFrom = ticks;
  }
  /* -y pP: the cut begins once seat N-1 sends an INITIAL of its own
   * value under position P, so P is in flight there when it does */
  if (CutAtPos && h->self == N - 1 && h->cutFrom == ~0u && dest < N && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST
   && tag[AC_TAG_BA] == h->self && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL) {
    unsigned int pos;

    linkAt(h, tag + AC_TAG_NAME, &pos);
    if (!pos)
      pos = h->top + 1;
    if (pos == CutAtPos) {
      struct timespec now;

      monoNow(&now);
      pthread_mutex_lock(&FoldMu);
      CutFromMs = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
      CutFrom = h->cutFrom = ticks;
      pthread_mutex_unlock(&FoldMu);
    }
  }
  /* -6: seats 0..t-1 hold the INITIAL of their own value, on every
   * class that carries it but the agreement's rows, under positions 1..HoldTo until they fold
   * that position; a name not yet in the reports is the position past
   * the last fold.  No correct seat echoes what it never got, so none
   * inputs 1 to a held seat's BA, none of those BAs decides 1, and
   * the N - t members are the seats not held, seat N-1 among them */
  if (HoldTo && h->self < MaxByz && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL
   && AC_TAG_CLASS(tag[0]) != AC_CLS_ACS && tag[AC_TAG_BA] == h->self) {
    unsigned int pos;

    linkAt(h, tag + AC_TAG_NAME, &pos);
    if (!pos)
      pos = h->top + 1;
    if (pos <= HoldTo && pos > h->top) {
      ++h->w.held;
      return (-1);
    }
  }
  /* -f 11, -f 12: the dealer sends seat 0 no (initial, v) of the payload
   * it signed at a spent slot, only its unit: seat 0 holds no value to
   * place the part under one root, so where the successor is installed
   * its gate cannot refuse it unverified, and the refusal is paid a
   * signature.  No correct seat echoes a part it refused, so seat 0
   * never accepts the value.  -f 15: none of the payload whose apex it
   * signed at slot 0 too, so seat 0, holding no value and no part, meets
   * that copy at the slot rule, ahead of its accept */
  if ((AC_FAULT_SPENT(Fault) || Fault == AC_FAULT_SLOTZERO) && h->self == N - 1 && !dest && h->test.dealt && inst == h->test.dealtAt
   && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST && AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL)
    return (-1);
  if (Censor && h->self == 0 && dest == N - 1 && AC_TAG_CLASS(tag[0]) == AC_CLS_DIST
   && (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL || AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)) {
    /* -C: the dealer sends seat N-1 no (initial, v) of its own and no
     * unit, ever; the others' readies carry N-1 to the accept and their
     * legs alone bring it the unit */
    if (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL)
      ++h->w.censored;
    return (-1);
  }
  /* -C 2: and seat 2 sends seat N-1 no exchange part of seat 0's unit,
   * so seat N-1 holds one part of it, below T = 2: the member kept
   * under threshold, its record without it, and seat 0's recover leg
   * of its own value brings the unit to the record's copy */
  if (Censor == 2 && h->self == 2 && dest == N - 1 && AC_TAG_CLASS(tag[0]) == AC_CLS_LEG
   && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && !tag[AC_TAG_BA]) {
    ++h->w.cut;
    ++h->w.cutUnit;
    return (-1);
  }
  /* -b 2048: of each row the Byzantine seat sends a seat, the first copy
   * goes under its own proof and every later one under a proof that
   * fails.  A row is what its receiver holds one of: its name, class,
   * kind, agreement, round and initiator, whatever value, payload or
   * annotation it carries.  So once the first has opened a leg or held
   * a part or a row, a copy is unproved wherever the receiver's state
   * next asks a proof of it; a copy that only says again what is held
   * passes unproved and asks none.  Bit 4096: every data part and
   * description of its recover legs under a proof that fails, its sign
   * parts, its rows and all else under its own, so it keeps its pace
   * and holds records when a returner asks: a receiver holding the rest
   * meets the part unproved where it would complete something */
  if ((Byz & 6144) && h->self == BzSeat) {
    unsigned char kb[5 + AC_HASH_MAX];
    unsigned char *o;
    unsigned char *r;
    unsigned long on;
    unsigned long k;
    unsigned int e;
    unsigned int i;
    unsigned int j;

    e = 6 + CommitSz;
    h->test.badMac = (Byz & 4096) && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE
                  && (AC_TAG_VALUE(tag[0]) == AC_PART_DATA || AC_TAG_VALUE(tag[0]) == AC_PART_DESC);
    if ((Byz & 2048) && 2 * h->byzRowsIn >= h->byzRows) {
      o = h->byzRow;
      on = h->byzRows;
      if ((h->byzRow = calloc(on ? 2 * on : 4096, e))) {
        h->byzRows = on ? 2 * on : 4096;
        while (on--) {
          if (!o[on * e])
            continue;
          for (k = 2166136261UL, i = 1; i < e; ++i)
            k = ((k ^ o[on * e + i]) * 16777619UL) & 0xffffffffUL;
          for (k &= h->byzRows - 1; h->byzRow[k * e]; k = (k + 1) & (h->byzRows - 1));
          memcpy(h->byzRow + k * e, o + on * e, e);
        }
        free(o);
      } else
        h->byzRow = o;
    }
    if ((Byz & 2048) && 2 * h->byzRowsIn < h->byzRows) {
      kb[0] = dest;
      kb[1] = tag[0] & (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE ? 0x3f : 0x33);
      kb[2] = tag[AC_TAG_BA];
      kb[3] = tag[AC_TAG_ROUND];
      kb[4] = tag[AC_TAG_INIT];
      memcpy(kb + 5, tag + AC_TAG_NAME, CommitSz);
      for (k = 2166136261UL, i = 0; i < e - 1; ++i)
        k = ((k ^ kb[i]) * 16777619UL) & 0xffffffffUL;
      for (k &= h->byzRows - 1; (r = h->byzRow + k * e)[0] && memcmp(r + 1, kb, e - 1);
           k = (k + 1) & (h->byzRows - 1));
      /* bit 32768: its recover legs to a seat at a position on a
       * schedule read from what that seat holds of them (the seen hook),
       * so that a leg there is whole, its INITIAL fed and its BESIDE
       * waiting on S's description, while S's copies still come.  The
       * first leg whose description it sends: that one dropped, its
       * next held back until the seat has every other leg's INITIAL fed
       * and unit held, then sent proved.  Every other leg: the first
       * copy of its description, and of its parts where the seat holds
       * the unit already, entered and dropped, so no proved one lands
       * past the description; its later copies held back until the seat
       * holds the description, so none spends the row's one reply a
       * tick ahead of it, then sent unproved: its INITIAL, its unit's
       * parts and its description, each refused where a proved one
       * would feed BESIDE.  Each copy held back on the seat holds this
       * seat's tick (the loop), so its legs' counts wait on the seat */
      if ((Byz & 32768) && AC_TAG_CLASS(tag[0]) == AC_CLS_RCV && dest < N
       && (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL || AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE)) {
        struct bzLeg *bl;
        const struct seenAt *sa;
        unsigned int x;
        int desc;
        int sDesc;
        int sUnit;
        int ready;

        for (j = 0; j < h->bzLegs && (h->bzLeg[j].dest != dest || memcmp(h->bzLeg[j].name, tag + AC_TAG_NAME, CommitSz)); ++j)
          ;
        bl = 0;
        if (j < h->bzLegs)
          bl = h->bzLeg + j;
        else if ((bl = realloc(h->bzLeg, (j + 1) * sizeof (*bl)))) {
          h->bzLeg = bl;
          h->bzLegs = j + 1;
          bl += j;
          memset(bl, 0, sizeof (*bl));
          bl->dest = dest;
          memcpy(bl->name, tag + AC_TAG_NAME, CommitSz);
        }
        if (bl) {
          x = tag[AC_TAG_BA];
          desc = AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC;
          if (AC_TAG_KIND(tag[0]) == BRACHA87_INITIAL)
            bl->sent[x >> 3] |= 1 << (x & 7);
          pthread_mutex_lock(&FoldMu);
          for (sa = Seen; sa < Seen + Seens && (sa->seat != dest || memcmp(sa->name, bl->name, CommitSz)); ++sa)
            ;
          if (sa == Seen + Seens)
            sa = 0;
          sDesc = sa && sa->desc;
          sUnit = sa && (sa->unit[x >> 3] >> (x & 7) & 1);
          for (ready = !!sa, i = 0; ready && i < N; ++i)
            if ((bl->sent[i >> 3] >> (i & 7) & 1) && i + 1 != bl->first)
              ready = (sa->opened[i >> 3] >> (i & 7) & 1) && (sa->unit[i >> 3] >> (i & 7) & 1);
          pthread_mutex_unlock(&FoldMu);
          if (desc && !bl->first) {
            bl->first = x + 1;
            ++h->w.byz;
            return (-1);
          }
          if (bl->first == x + 1) {
            if (desc && !r[0] && !ready) {
              h->bzWait = 1;
              h->bzWaitLeg = j;
              ++h->w.byz;
              return (-1);
            }
          } else if (bl->first) {
            if (r[0] && !sDesc) {
              if (h->bzWait != 1) {
                h->bzWait = 2;
                h->bzWaitLeg = j;
              }
              ++h->w.byz;
              return (-1);
            }
            if (!r[0] && (desc || (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && sUnit))) {
              r[0] = 1;
              memcpy(r + 1, kb, e - 1);
              ++h->byzRowsIn;
              ++h->w.byz;
              return (-1);
            }
          }
        }
      }
      if (r[0])
        h->test.badMac = 1;
      else {
        r[0] = 1;
        memcpy(r + 1, kb, e - 1);
        ++h->byzRowsIn;
      }
    }
  }
  return (len);
}

/* -I: the seat's recording played back, whatever it is doing */
static void
olderPlay(
  struct hseat *h
){
  const struct acPar *S;
  unsigned char *o;
  unsigned int cp;

  S = &P;
  for (cp = 0; h->oldN && cp < Older; ++cp) {
    o = h->old + rndUniform(h->oldN) * (3UL + DgramMax);
    if (Exec ? execPut(h, o[0], o + 3, (o[1] << 8) | o[2])
             : sendto(h->fd, o + 3, (o[1] << 8) | o[2], 0, (struct sockaddr *)&h->addr[o[0]], sizeof (h->addr[o[0]])) >= 0)
      ++h->w.sent;
  }
}

/* -b 32768: what this seat holds of the Byzantine seat's recover legs,
 * read by that seat's schedule; a seat whose table cannot grow records
 * nothing more, the schedule then holding its copies back */
static void
hSeen(
  void *ctx
 ,const unsigned char *name
 ,unsigned int s
 ,unsigned int x
 ,unsigned int what
){
  struct hseat *h;
  const struct acPar *S;
  struct seenAt *sa;

  h = ctx;
  S = &P;
  if ((Byz & 4096) && s == BzSeat && (what & 4))
    ++h->w.bzDesc;
  if (!(Byz & (32768 | 65536)) || s != BzSeat || h->self == BzSeat)
    return;
  pthread_mutex_lock(&FoldMu);
  for (sa = Seen; sa < Seen + Seens && (sa->seat != h->self || memcmp(sa->name, name, CommitSz)); ++sa)
    ;
  if (sa == Seen + Seens) {
    if (!(sa = realloc(Seen, (Seens + 1) * sizeof (*sa)))) {
      pthread_mutex_unlock(&FoldMu);
      return;
    }
    Seen = sa;
    sa += Seens++;
    memset(sa, 0, sizeof (*sa));
    sa->seat = h->self;
    memcpy(sa->name, name, CommitSz);
  }
  if (what & 1)
    sa->opened[x >> 3] |= 1 << (x & 7);
  if (what & 2)
    sa->unit[x >> 3] |= 1 << (x & 7);
  if (what & 4)
    sa->desc = 1;
  pthread_mutex_unlock(&FoldMu);
}

/* the harness's adversary at the seat's ingress: the cuts (-x, -U, -Y,
 * -y) and the scheduler's split (-S), on the message, after the framer */
static int
hIngress(
  void *ctx
 ,const unsigned char *tag
 ,const unsigned char *payload
 ,unsigned int len
){
  struct hseat *h;
  const struct acPar *S;
  unsigned int ticks;
  unsigned int kind;
  unsigned int cls;

  (void)payload;
  (void)len;
  h = ctx;
  S = &P;
  ticks = acTicks(h->seat);
  kind = AC_TAG_KIND(tag[0]);
  cls = AC_TAG_CLASS(tag[0]);
  /* -T: what the seat got, by the phase */
  if (NLinks && tag[AC_TAG_SENDER] < N) {
    unsigned int ph;
    unsigned int pos;

    if ((ph = linkAt(h, tag + AC_TAG_NAME, &pos)) < NLinks) {
      ++LinkGot[h->self][ph][tag[AC_TAG_SENDER]][cls * 4 + kind];
      if (!pos)
        ++LinkAhead[h->self][ph];
      else {
        if (pos < h->chains)
          ++LinkOld[h->self][ph];
        if (!LinkPos[h->self][ph][2] || pos < LinkPos[h->self][ph][2])
          LinkPos[h->self][ph][2] = pos;
        if (pos > LinkPos[h->self][ph][3])
          LinkPos[h->self][ph][3] = pos;
      }
    }
  }
  /* -x: the cut seat's ingress is dropped unread */
  if (Cut && (CutAll || h->self == N - 1) && ticks >= h->cutFrom && (ticks - h->cutFrom < Cut || h->cutHeld)) {
    ++h->w.cut;
    ++h->w.cutIn;
    if (kind == BRACHA87_BESIDE)
      ++h->w.cutUnit;
    return (0);
  }
  /* -1: seat N-1's recover descriptions dropped until a leg's INITIAL
   * has met its machine at its count; the lift is seen at the next
   * arrival */
  if (DescHold && h->self == N - 1) {
    if (h->descLift && h->test.left != h->leftAtLift) {
      h->leftAtLift = h->test.left;
      pthread_mutex_lock(&FoldMu);
      if (!DescLeftTick)
        DescLeftTick = ticks;
      pthread_mutex_unlock(&FoldMu);
    }
    if (h->test.rcvAgain && !h->descLift) {
      unsigned int b;

      for (b = 0; DescHold == 2 && b < sizeof (h->descFrom) && !(h->descFrom[b] & ~h->test.rcvAgainFrom[b]); ++b)
        ;
      if (DescHold == 1 || b == sizeof (h->descFrom)) {
        h->descLift = 1;
        h->leftAtLift = h->test.left;
        pthread_mutex_lock(&FoldMu);
        DescLift = 1;
        DescLiftTick = ticks;
        pthread_mutex_unlock(&FoldMu);
      }
    }
    if (!h->descLift && cls == AC_CLS_RCV && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC) {
      if (tag[AC_TAG_SENDER] < N)
        h->descFrom[tag[AC_TAG_SENDER] >> 3] |= 1 << (tag[AC_TAG_SENDER] & 7);
      pthread_mutex_lock(&FoldMu);
      if (!DescNamed) {
        DescNamed = 1;
        memcpy(DescName, tag + AC_TAG_NAME, CommitSz);
      }
      pthread_mutex_unlock(&FoldMu);
      ++h->w.descHeld;
      return (0);
    }
  }
  /* -b 65536: seat N-1's descriptions of position 1 dropped until it
   * holds the noop the Byzantine seat's leg carried first, so nothing
   * gives it X's value there before */
  if ((Byz & 65536) && h->self == N - 1 && cls == AC_CLS_RCV && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DESC
   && !memcmp(tag + AC_TAG_NAME, h->genesis, CommitSz)) {
    const struct seenAt *sa;
    int held;

    pthread_mutex_lock(&FoldMu);
    for (sa = Seen; sa < Seen + Seens && (sa->seat != h->self || memcmp(sa->name, h->genesis, CommitSz)); ++sa)
      ;
    held = RelX && sa < Seen + Seens && (sa->unit[(RelX - 1) >> 3] >> ((RelX - 1) & 7) & 1);
    pthread_mutex_unlock(&FoldMu);
    if (!held) {
      ++h->w.cut;
      ++h->w.cutUnit;
      return (0);
    }
  }
  /* -U: the cut seat's ingress of the exchange is dropped unread; the
   * agreement's rows and the dealt units are delivered, so the seat
   * reaches SUBSET holding what it was dealt and no more */
  if ((CutAll || h->self == N - 1) && CutUnit && ticks >= h->cutFrom && ticks - h->cutFrom < CutUnit
   && cls == AC_CLS_LEG) {
    ++h->w.cut;
    if (kind == BRACHA87_BESIDE)
      ++h->w.cutUnit;
    return (0);
  }
  /* -o: a data part of seat N-1's value, under the first position that
   * carries one: seat 2's reaches both seats; seat 0's reaches seat 1;
   * seat N-1's own reaches seat 0 past the tick; no other reaches either */
  if (LapseAt && h->self < 2 && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DATA
   && tag[AC_TAG_BA] == N - 1) {
    if (!h->lapseSet) {
      h->lapseSet = 1;
      memcpy(h->lapseName, tag + AC_TAG_NAME, CommitSz);
    }
    if (!memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz) && tag[AC_TAG_SENDER] != 2
     && !(h->self && !tag[AC_TAG_SENDER])
     && !(!h->self && tag[AC_TAG_SENDER] == N - 1 && (LapseWord ? h->lapseGo : ticks >= LapseAt))) {
      ++h->w.cut;
      ++h->w.cutUnit;
      return (0);
    }
  }
  /* -3: every word on seat N-1's own broadcasts heard, so it owes no
   * re-send, and nothing of another's broadcast, so it has nothing to fold */
  if (OwnOnly && h->self == N - 1 && ticks < OwnOnly && tag[AC_TAG_INIT] != N - 1) {
    ++h->w.cut;
    if (kind == BRACHA87_BESIDE)
      ++h->w.cutUnit;
    return (0);
  }
  /* -4: under the first position seat 1 is dealt no unit and is no
   * member, so it folds with nothing to carry; the asker, seat 2 (0
   * under :a), hears no agreement before the tick and nothing of seat
   * 3's recover legs, so its second description can only be seat 1's */
  if (NoDesc && !h->lapseSet) {
    h->lapseSet = 1;
    memcpy(h->lapseName, tag + AC_TAG_NAME, CommitSz);
  }
  if (NoDesc && !memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz)
   && (h->self == 1 ? cls == AC_CLS_DIST && kind == BRACHA87_BESIDE
                    : (cls == AC_CLS_DIST && tag[AC_TAG_BA] == 1)
                   || (h->self == NoDescAsk && ((ticks < NoDesc && cls == AC_CLS_ACS) || (cls == AC_CLS_RCV && tag[AC_TAG_SENDER] == 3))))) {
    ++h->w.cut;
    if (h->self == 1)
      ++h->w.cutUnit;
    return (0);
  }
  /* -5: at seat N-1 nothing of seat 0's on its own broadcasts, so its re-send
   * goes on; at seat 0 nothing it deals until it is back; under the first
   * position with a data part of its value, such a part only from seats 2
   * and 3 at seat 0, and 2 and 0 at seat 1 */
  if (LatePast && tag[AC_TAG_BA] == N - 1) {
    int back;

    pthread_mutex_lock(&FoldMu);
    back = LateBack;
    pthread_mutex_unlock(&FoldMu);
    if (h->self < 2 && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DATA && !h->lapseSet) {
      h->lapseSet = 1;
      memcpy(h->lapseName, tag + AC_TAG_NAME, CommitSz);
    }
    if (h->self == N - 1
     ? cls == AC_CLS_DIST && !tag[AC_TAG_SENDER]
     : h->self < 2 && kind == BRACHA87_BESIDE
       && ((!h->self && cls == AC_CLS_DIST && !back
            && (LatePast == 1 || AC_TAG_VALUE(tag[0]) == AC_PART_DATA))
        || (AC_TAG_VALUE(tag[0]) == AC_PART_DATA && !memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz)
         && tag[AC_TAG_SENDER] != 2 && tag[AC_TAG_SENDER] != (h->self ? 0 : 3)
         && (h->self || tag[AC_TAG_SENDER] != N - 1)))) {
      ++h->w.cut;
      if (kind == BRACHA87_BESIDE)
        ++h->w.cutUnit;
      return (0);
    }
  }
  /* -8: at seat 0, every data part of seat 2's value under the third
   * position to carry one, from every seat, until seat 0's framer is held */
  if (HoldKept && !h->self && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DATA && tag[AC_TAG_BA] == 2) {
    unsigned int j;

    /* names, not runs of them: an earlier position's part re-sent after
     * a newer one's is that earlier position still */
    for (j = 0; j < h->holdSet && memcmp(h->holdName[j], tag + AC_TAG_NAME, CommitSz); ++j)
      ;
    if (j == h->holdSet && h->holdSet < 3)
      memcpy(h->holdName[h->holdSet++], tag + AC_TAG_NAME, CommitSz);
    if (!h->holdPass) {
      pthread_mutex_lock(&FoldMu);
      h->holdPass = HoldOn;
      pthread_mutex_unlock(&FoldMu);
    }
    if (h->holdSet == 3 && !h->holdPass && !memcmp(h->holdName[2], tag + AC_TAG_NAME, CommitSz)) {
      ++h->w.cut;
      ++h->w.cutUnit;
      return (0);
    }
  }
  /* -N: a data part of seat N-1's value at seat 0, under the first position
   * that carries one: the dealer's never, another seat's from the tick */
  if (StrandAt && !h->self && kind == BRACHA87_BESIDE && AC_TAG_VALUE(tag[0]) == AC_PART_DATA
   && tag[AC_TAG_BA] == N - 1) {
    if (!h->lapseSet) {
      h->lapseSet = 1;
      memcpy(h->lapseName, tag + AC_TAG_NAME, CommitSz);
    }
    if (!memcmp(h->lapseName, tag + AC_TAG_NAME, CommitSz) && (tag[AC_TAG_SENDER] == N - 1 || ticks < StrandAt)) {
      ++h->w.cut;
      ++h->w.cutUnit;
      return (0);
    }
  }
  /* -q: the agreement alone is dropped unread */
  if (CutAgr && h->self == N - 1 && ticks < CutAgr && cls == AC_CLS_ACS) {
    ++h->w.cut;
    return (0);
  }
  /* -S: the scheduler withholds the readies of seat N-1's value from
   * seats 0..k-1 past patience, so their BA for it enters 0 while the
   * others' enters 1, and holds the readies of that BA's broadcasts
   * initiated in the other group, so each group accepts its own first
   * and the sample that turns the round keeps its majority: the split,
   * which the coins alone decide */
  if (SplitM && ticks < SplitM && tag[AC_TAG_BA] == N - 1 && kind == BRACHA87_READY
   && ((cls == AC_CLS_DIST && h->self < SplitK)
    || (cls == AC_CLS_ACS && (h->self < SplitK) != (tag[AC_TAG_INIT] < SplitK)))) {
    ++h->w.cut;
    return (0);
  }
  /* -b 256: a rewritten tag the library takes here, by the counter it
   * is for; each is a row, a train of one fragment, so never a loss
   * notice, which only a train left short makes */
  if ((Byz & 256) && tag[AC_TAG_SENDER] == BzSeat && h->self != BzSeat) {
    const unsigned char *bt;

    pthread_mutex_lock(&FoldMu);
    for (bt = ByzTag; bt < ByzTag + ByzTags * BYZTAG_SZ
         && (bt[0] != h->self || bt[2] != (len >> 8 & 0xff) || bt[3] != (len & 0xff)
          || memcmp(bt + 4, tag, AC_TAG_SIZE(CommitSz))); bt += BYZTAG_SZ)
      ;
    if (bt < ByzTag + ByzTags * BYZTAG_SZ)
      ++*(bt[1] ? &h->w.byzNotInit : &h->w.byzMal);
    pthread_mutex_unlock(&FoldMu);
  }
  return (1);
}

/*
 * The seat's datagram to the wire, judged once by the declared network
 * -- a burst or the steady loss, then the bucket -- before -L or the
 * send.  A send the socket would not take, or the kernel had no buffer
 * for, is not taken: the seat keeps it due and this loop waits for the
 * socket; any other refusal is the kernel's loss, taken all the same.
 */
static int
hSend(
  void *ctx
 ,unsigned char dest
 ,const unsigned char *dg
 ,unsigned int dgl
){
  struct hseat *h;
  const struct acPar *S;
  struct timespec now;
  unsigned long us;
  int lose;

  h = ctx;
  S = &P;
  if (h->pushOwed) {
    h->pushOwed = 0;
    if (dest == h->pushDest && dgl == h->pushLen && !memcmp(dg, h->ibuf + DgramMax + 1, dgl))
      ++h->w.pushSame;
    else
      ++h->w.pushOther;
  }
  /* -O E: a datagram to a scene's receiver carrying its message, a
   * fragment of it, held whole until the receiver's line releases it,
   * as a network holds what it chooses: the bytes as framed, so what
   * the receiver is fed is this seat's own word.  Every scene that
   * takes it holds it, so scenes sharing a receiver are coupled where a
   * datagram carries both their messages: it waits for every one of
   * their releases.  Fed, it passes no declared network again: the
   * bucket, -L and the copies saw it no more than a cut does */
  if (NScenes) {
    struct scene *sc;
    const unsigned char *t;
    unsigned int cp;
    unsigned int fl;
    unsigned int k;
    unsigned int si;
    unsigned int mask;
    int take;
    int go;

    for (mask = 0, sc = Scenes; sc < Scenes + NScenes; ++sc) {
      if (dest != sc->to || (sc->from != AC_SEATS && h->self != sc->from))
        continue;
      si = sc - Scenes;
      pthread_mutex_lock(&FoldMu);
      go = sc->go || !sc->started;          /* released, or not yet holding */
      pthread_mutex_unlock(&FoldMu);
      for (take = 0, cp = 0; !go && !take && cp + AC_TAG_SIZE(CommitSz) + 5 <= dgl - HALFSIPHASH_HSH_SZ;) {
        t = dg + cp;
        take = (sc->cls < 0 || AC_TAG_CLASS(t[0]) == sc->cls) && (sc->kind < 0 || AC_TAG_KIND(t[0]) == sc->kind)
            && (sc->val < 0 || (AC_TAG_KIND(t[0]) == BRACHA87_BESIDE && AC_TAG_VALUE(t[0]) == sc->val))
            && (sc->x == AC_SEATS || t[AC_TAG_BA] == sc->x);
        if (take && sc->pos == 1)
          take = !memcmp(t + AC_TAG_NAME, h->genesis, CommitSz);
        else if (take && sc->pos) {
          for (k = 0; k < Slots && h->res[k].stepped && memcmp(t + AC_TAG_NAME, h->res[k].link, CommitSz); ++k)
            ;
          take = k < Slots && h->res[k].stepped && k + 2 == sc->pos;
        }
        /* or a fragment of a train one held carried: the train and its
         * re-sends go as one, so the receiver's framer never meets half
         * of one beside another */
        for (k = 0; !take && k < h->scTags[si]; ++k)
          take = !memcmp(t, h->scTag[si] + k * AC_TAG_SIZE(CommitSz), AC_TAG_SIZE(CommitSz));
        fl = dg[cp + AC_TAG_SIZE(CommitSz) + 4];
        cp += AC_TAG_SIZE(CommitSz) + 5;
        if (fl & 0x80)
          fl = (((fl & 0x7f) << 7) | (dg[cp++] & 0x7f)) + 1;
        cp += fl;
      }
      if (!take)
        continue;
      mask |= 1u << si;
      /* each train of more than one fragment it carries, held from here */
      for (cp = 0; cp + AC_TAG_SIZE(CommitSz) + 5 <= dgl - HALFSIPHASH_HSH_SZ;) {
        t = dg + cp;
        fl = dg[cp + AC_TAG_SIZE(CommitSz)] || dg[cp + AC_TAG_SIZE(CommitSz) + 1];  /* k - 1 or m: fragments more */
        for (k = 0; fl && k < h->scTags[si] && memcmp(t, h->scTag[si] + k * AC_TAG_SIZE(CommitSz), AC_TAG_SIZE(CommitSz)); ++k)
          ;
        if (fl && k == h->scTags[si]) {
          if (h->scTags[si] == h->scTagCap[si]) {
            unsigned char *g;

            if ((g = realloc(h->scTag[si], (h->scTagCap[si] ? 2 * h->scTagCap[si] : 16) * AC_TAG_SIZE(CommitSz)))) {
              h->scTag[si] = g;
              h->scTagCap[si] = h->scTagCap[si] ? 2 * h->scTagCap[si] : 16;
            }
          }
          if (h->scTags[si] < h->scTagCap[si])
            memcpy(h->scTag[si] + h->scTags[si]++ * AC_TAG_SIZE(CommitSz), t, AC_TAG_SIZE(CommitSz));
          else {
            pthread_mutex_lock(&FoldMu);
            ++ScTagOver;
            pthread_mutex_unlock(&FoldMu);
          }
        }
        fl = dg[cp + AC_TAG_SIZE(CommitSz) + 4];
        cp += AC_TAG_SIZE(CommitSz) + 5;
        if (fl & 0x80)
          fl = (((fl & 0x7f) << 7) | (dg[cp++] & 0x7f)) + 1;
        cp += fl;
      }
    }
    /* held for every scene that took it, until each is released */
    if (mask) {
      struct dq *q;

      ++h->w.sent;                      /* to the network, which holds it */
      pthread_mutex_lock(&FoldMu);
      if ((q = malloc(sizeof (*q) + dgl))) {
        q->next = 0;
        q->len = dgl;
        q->to = dest;
        q->scenes = mask;
        memcpy(q->b, dg, dgl);
        *ScQt = q;
        ScQt = &q->next;
      }
      for (si = 0; si < NScenes; ++si)
        if (mask >> si & 1) {
          if (q)
            ++Scenes[si].held;
          else
            ++Scenes[si].over;
        }
      if (!q)
        ++ScOver;
      pthread_mutex_unlock(&FoldMu);
      return (1);
    }
  }
  if (h->sendBlocked || h->noBufs)
    goto pushed;
  if (PushEvery && h->self == N - 1 && !(++h->pushNum % PushEvery)) {
    h->sendBlocked = 1;                 /* as the socket's EAGAIN: POLLOUT to wait on */
    goto pushed;
  }
  monoNow(&now);
  us = MONO(now);
  lose = 0;
  if (BurstLen && dest < N) {
    if (h->geBad[dest] && us - h->geEnd[dest] <= ~0UL / 2) {
      h->geBad[dest] = 0;
      h->geLast[dest] = us;
    }
    if (!h->geBad[dest] && DropPct && DropPct < BurstDrop) {
      unsigned long el;
      unsigned long good;

      el = (us - h->geLast[dest]) / 1000;
      h->geLast[dest] += el * 1000;       /* the part of a ms not yet read stays */
      if ((good = (unsigned long)BurstLen * (BurstDrop - DropPct) / DropPct) > 0xfffffffeUL)
        good = 0xfffffffeUL;
      if (el > good)
        el = good;
      if (good && el && rndUniform(good) < el) {
        h->geBad[dest] = 1;
        h->geEnd[dest] = us + 1000UL * (1 + rndUniform(2 * BurstLen));
      }
    }
    lose = h->geBad[dest] && BurstDrop && rndUniform(100) < BurstDrop;
  } else if (!BurstLen && DropPct && rndUniform(100) < DropPct)
    lose = 1;
  if (!lose) {
    unsigned long ms;
    unsigned long fill;
    unsigned long cost;

    /* refilled by the ms, the part of one not yet earned kept */
    if ((ms = (us - h->bwLast) / 1000)) {
      fill = ms >= 1000 ? BwLimit : BwLimit / 1000 * ms + BwLimit % 1000 * ms / 1000;
      if ((h->bwTokens += fill) > BwLimit)
        h->bwTokens = BwLimit;
      h->bwLast += ms * 1000;
    }
    cost = 8UL * (IPUDP_HDR + dgl);
    if (h->bwTokens >= cost)
      h->bwTokens -= cost;
    else
      lose = 1;
  }
  if (lose) {
    ++h->w.stressed;
    return (1);
  }
  if (DelayMs) {
    struct dq *q;
    struct dq **qp;

    if ((q = malloc(sizeof (*q) + 1 + sizeof (struct sockaddr_in) + dgl))) {
      q->due = us + 1000UL * (DelayFixed ? DelayMs : rndUniform(DelayMs + 1));
      q->len = 1 + sizeof (struct sockaddr_in) + dgl;
      q->to = dest;
      q->b[0] = sizeof (struct sockaddr_in);
      memcpy(q->b + 1, &h->addr[dest], sizeof (struct sockaddr_in));
      memcpy(q->b + 1 + sizeof (struct sockaddr_in), dg, dgl);
      /* by deadline, after any due no later */
      for (qp = &h->dq; *qp && q->due - (*qp)->due <= ~0UL / 2; qp = &(*qp)->next)
        ;
      q->next = *qp;
      *qp = q;
    } else
      ++h->w.dqDrop;
    return (1);
  }
  /* -V: the executor's wire takes it, refused only by its memory */
  if (Exec ? !execPut(h, dest, dg, dgl) : sendto(h->fd, dg, dgl, 0, (struct sockaddr *)&h->addr[dest], sizeof (h->addr[dest])) < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      h->sendBlocked = 1;
      goto pushed;
    }
    if (errno == ENOBUFS) {
      ++h->w.noBufs;
      h->noBufs = 1;
      goto pushed;
    }
    ++h->w.refused;
  } else {
    unsigned int cp;

    ++h->w.sent;
    ++h->w.sentTo[dest];
    for (cp = 0; cp < Copies; ++cp)
      if (Exec ? execPut(h, dest, dg, dgl) : sendto(h->fd, dg, dgl, 0, (struct sockaddr *)&h->addr[dest], sizeof (h->addr[dest])) >= 0)
        ++h->w.sent;
    if (Older && (h->old || (h->old = malloc(OLDER_KEPT * (3UL + DgramMax))))) {
      unsigned char *o;
      unsigned int slot;
      int take;

      olderPlay(h);
      /* -h: a fragment at a time, for a recover leg's INITIAL among them */
      take = !OlderRcv;
      for (cp = 0; !take && cp + AC_TAG_SIZE(CommitSz) + 5 <= dgl - HALFSIPHASH_HSH_SZ;) {
        unsigned int fl;

        take = AC_TAG_CLASS(dg[cp]) == AC_CLS_RCV && AC_TAG_KIND(dg[cp]) == BRACHA87_INITIAL;
        fl = dg[cp + AC_TAG_SIZE(CommitSz) + 4];
        cp += AC_TAG_SIZE(CommitSz) + 5;
        if (fl & 0x80)
          fl = (((fl & 0x7f) << 7) | (dg[cp++] & 0x7f)) + 1;
        cp += fl;
      }
      if (take) {
        /* the recording: every one kept, then each one in a random place */
        slot = h->oldN < OLDER_KEPT ? h->oldN++ : rndUniform(OLDER_KEPT);
        o = h->old + slot * (3UL + DgramMax);
        o[0] = dest;
        o[1] = dgl >> 8;
        o[2] = dgl;
        memcpy(o + 3, dg, dgl);
      }
    }
  }
  return (1);

  /* the socket's push back: the datagram stays due (ac.h), so the next
   * send is to be it */
pushed:
  ++h->w.pushed;
  memcpy(h->ibuf + DgramMax + 1, dg, dgl);
  h->pushLen = dgl;
  h->pushDest = dest;
  h->pushOwed = 1;
  return (0);
}

/*
 * The seat's thread.  The bootstrap, the operator/seat rendezvous: the
 * seat is made, the wire is bound, its public key goes up, the roster
 * comes down and deals it, ready goes up and the go comes down, so
 * every socket is bound before any seat sends; a seat that fails here
 * says so with a null record, which is what releases the operator's
 * barrier.  Then the loop: -L's held datagrams that are due, the seat's
 * pass, the operator's word, a datagram from the socket to the seat,
 * else the wait.  The stop is the operator's two words.  Under -V it is
 * no thread: wherever the thread would wait (the roster, the go, a
 * freeze, the loop's wait, the stop's, the D) it returns to the
 * executor and is entered again there, so what it carries across a
 * wait is its hseat's, never a local's.
 */
static void *
processT(
  void *v
){
  struct hseat *h;
  const struct acPar *S;
  struct acPar p;
  struct timespec now;
  struct timespec slept;
  struct pollfd pf[2];
  struct sockaddr_storage from;
  unsigned char word[sizeof (void *)];
  unsigned char *kp;
  struct roster *ros;
  struct processResult *rp;
  unsigned long us;
  socklen_t fl;
  long waitUs;
  unsigned long waitMs;
  unsigned long wu;
  fd_set rd;
  fd_set wr;
  struct timeval tv;
  unsigned long dueMs;
  long n;
  unsigned int e;
  unsigned int wl;

  h = v;
  S = &P;
  kp = 0;
  ros = 0;
  /* -V: entered again where it left, on the clock now: the loop reads
   * us past a freeze it may leave by the cap's check */
  monoNow(&now);
  us = MONO(now);
  switch (h->at) {
  case XR_ROSTER:
    goto rosterIn;
  case XR_GO:
    goto goIn;
  case XR_POLL:
    goto polled;
  case XR_FRZ8:
    goto frozen8;
  case XR_FRZ5:
    goto frozen5;
  case XR_FRZQ:
    goto frozenQ;
  case XR_STOP:
    goto stopPolled;
  case XR_D:
    goto dWait;
  default:
    break;
  }
  h->cb.ctx = h;
  h->cb.chain = hChain;
  h->cb.message = hMessage;
  h->cb.released = hReleased;
  h->cb.send = hSend;
  h->cb.random = hRandom;
  h->cb.propose = hPropose;
  for (e = 0; e < NScenes; ++e) {
    if (Scenes[e].to == h->self)
      h->scene = 1;
    if (Scenes[e].by == h->self || (*Scenes[e].st && Scenes[e].stBy == h->self))
      h->sceneBy = 1;
  }
  h->cb.trace = Trace || (QuietLeg && h->self == N - 1) || (NoDescEnd && h->self == 1) || (LapseWord && !h->self)
              || (CutUnitRec && h->self == N - 1) || (PoolInit && h->self == MaxByz) || h->sceneBy ? hTrace : 0;
  h->test = Knobs;
  h->test.ctx = h;
  h->test.egress = hEgress;
  h->test.ingress = hIngress;
  h->test.seen = hSeen;
  h->test.fault = h->self == N - 1 ? Fault : 0;
  h->test.poolWhole = h->self == N - 1 && PoolHold == 2;
  h->test.poolSame = h->self == N - 1 && PoolSame;
  h->test.badMac = (Byz & 128) && h->self == BzSeat;
  h->test.sayPast = (Byz && h->self == BzSeat ? 3 : 0) | (Fault && h->self == N - 1 ? 2 : 0);
  h->test.tagAudit = TagAudit;
  h->test.lag = h->self == N - 1 ? Lag : 0;
  h->test.lose = h->self == N - 1 && LoseOnce;
  h->test.descHeld = h->self == 1 ? DescWait : 0;
  h->test.refuse = h->self == N - 1 ? Refuse : 0;
  h->test.memOnce = h->self == MemSeat && (MemOnce || MemMake);
  /* the making and the go are refused by -O i alone, the making
   * before the run; -O m:p:k marks every site but its one */
  h->test.memDone[AC_MEM_MAKE] = h->test.memDone[AC_MEM_GO] = ~0UL;
  if (h->test.memOnce && (MemSite || MemMake)) {
    for (e = 0; e < AC_MEM_PATHS; ++e)
      h->test.memDone[e] = ~0UL;
    if (MemSite)
      h->test.memDone[MemPath] &= ~(1UL << (MemSite - 1));
    else
      h->test.memDone[AC_MEM_GO] = 0;
  }
  h->test.tableSize = IgrTable;
  h->test.ringStart = h->self == N - 1 ? RingStart : 0;
  h->test.ringEnd = h->self == N - 1 ? RingEnd : 0;
  h->test.hufShort = h->self == N - 1 ? HufShort : 0;
  h->test.holdKept = !h->self && HoldKept;
  h->test.holdIdle = HoldIdle;
  h->test.refuseAt = RefuseAt;
  h->test.refuseEver = h->self == N - 1 && RefuseEver;
  p = P;                                /* the deal is shared; self is this thread's */
  p.self = h->self;
  if (!(h->seat = acTestInit(&p, &h->cb, &h->test)))
    goto bootFail;
  /* the wire: one bound socket for both directions, its receive buffer
   * the kernel's default, or seat N-1's the smaller one -G declares (a
   * bind conflict is a configuration error and fails loudly); under -V
   * the executor's */
  if (!Exec) {
    if ((h->fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
      perror("socket");
      goto bootFail;
    }
    if (RcvBuf && h->self == N - 1) {
      int rb;

      rb = RcvBuf;
      if (setsockopt(h->fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof (rb))) {
        perror("setsockopt");
        goto bootFail;
      }
    }
    if (bind(h->fd, (struct sockaddr *)&h->listen, sizeof (h->listen))) {
      fprintf(stderr, "seat %u: bind(%u): %s\n", h->self,
              (unsigned int)ntohs(h->listen.sin_port), strerror(errno));
      goto bootFail;
    }
  }
  /* up: the public key */
  if (!(kp = malloc(SignSz)))
    goto bootFail;
  memcpy(kp, acPub(h->seat), SignSz);
  if (!opSend(h->op, &kp, sizeof (kp)))
    goto bootFail;
  kp = 0;
  /* down: the roster */
  if (Exec && !opReady(h->op)) {
    h->at = XR_ROSTER;
    goto opWait;
  }
rosterIn:
  /* a word short of a record (the stop's, under -V once the seats
   * stalled) leaves a pointer part written: none */
  if (opRecv(h->op, &ros, sizeof (ros)) != sizeof (ros) || !ros) {
    ros = 0;
    goto bootFail;
  }
  if (ros->cnt != N - 1)
    goto bootFail;
  memcpy(h->genesis, ros->genesis, CommitSz);
  h->addr[h->self] = h->listen;
  for (e = 0; e < ros->cnt; ++e) {
    if (ros->e[e].id >= N || ros->e[e].id == h->self
     || acDeal(h->seat, ros->e[e].id, ros->e[e].psk, ros->e[e].pub))
      goto bootFail;
    h->addr[ros->e[e].id] = ros->e[e].addr;
  }
  rosterDealloc(ros);
  ros = 0;
  /* up: ready; down: go */
  if (!(kp = malloc(1)))
    goto bootFail;
  *kp = 1;
  if (!opSend(h->op, &kp, sizeof (kp)))
    goto bootFail;
  kp = 0;
  if (Exec && !opReady(h->op)) {
    h->at = XR_GO;
    goto opWait;
  }
goIn:
  if (opRecv(h->op, &ros, sizeof (ros)) != sizeof (ros) || !ros) {
    ros = 0;
    goto bootFail;
  }
  rosterDealloc(ros);
  ros = 0;
  if ((!Exec && fcntl(h->fd, F_SETFL, fcntl(h->fd, F_GETFL) | O_NONBLOCK) < 0)
   || fcntl(h->op, F_SETFL, fcntl(h->op, F_GETFL) | O_NONBLOCK) < 0)
    goto bootFail;
  monoNow(&now);
  us = MONO(now);
  for (e = 0; e < N; ++e)
    h->geLast[e] = us;
  h->bwLast = us;
  h->bwTokens = BwLimit;
  h->goUs = us;
  if (!Exec) {
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
    h->cpuMark = USEC(now);
  }
  /* -O i: the go refused at each framer leaves the seat to go again */
  while (acGo(h->seat, h->genesis, us))
    if (!MemMake || h->self != N - 1 || ++h->w.goRefused > 2)
      goto bootFail;
  h->booted = 1;
  h->cutHeld = Cut && !CutAll && h->self == N - 1;
  h->pauseFrom = PauseAtPos ? ~0u : PauseFrom;
  h->pause2From = ~0u;
  h->cutFrom = CutFrom;
  {
    unsigned char z[AC_PSK + AC_HASH_MAX];

    /* a deal and a second go after the go are refused */
    memset(z, 0, sizeof (z));
    if (acDeal(h->seat, (h->self + 1) % N, z, z + AC_PSK) != -1 || acGo(h->seat, h->genesis, us) != -1) {
      pthread_mutex_lock(&FoldMu);
      ++ApiLate;
      pthread_mutex_unlock(&FoldMu);
    }
  }
  goto loop;

bootFail:
  fprintf(stderr, "seat %u: bootstrap failed\n", h->self);
  rosterDealloc(ros);
  free(kp);
  kp = 0;
  opSend(h->op, &kp, sizeof (kp));
  goto exit;

  /*
   * -L's held datagrams that are due, to the socket; a send the socket
   * would not take leaves the datagram where it is, POLLOUT to wait on.
   */
flush:
  while (!h->sendBlocked && !h->noBufs && h->dq && us - h->dq->due <= ~0UL / 2) {
    struct dq *q;
    struct sockaddr_in to;

    q = h->dq;
    memcpy(&to, q->b + 1, sizeof (to));
    if (Exec ? !execPut(h, q->to, q->b + 1 + q->b[0], q->len - 1 - q->b[0])
             : sendto(h->fd, q->b + 1 + q->b[0], q->len - 1 - q->b[0], 0, (struct sockaddr *)&to, sizeof (to)) < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        h->sendBlocked = 1;
        break;
      }
      if (errno == ENOBUFS) {
        ++h->w.noBufs;
        h->noBufs = 1;
        break;
      }
      ++h->w.refused;
    } else {
      unsigned int cp;

      ++h->w.sent;
      for (cp = 0; cp < Copies; ++cp)
        if (Exec ? execPut(h, q->to, q->b + 1 + q->b[0], q->len - 1 - q->b[0])
                 : sendto(h->fd, q->b + 1 + q->b[0], q->len - 1 - q->b[0], 0, (struct sockaddr *)&to, sizeof (to)) >= 0)
          ++h->w.sent;
    }
    h->dq = q->next;
    free(q);
  }
  if (h->booted == 1)
    goto flushDone;
  goto flushDone2;

loop:
  for (;;) {
    /* -x rK: each seat's records made and let go, to seat N-1's cut;
     * and past the cut, a record let go while seat N-1 is behind */
    if (CutRecs) {
      struct acCounters rk;

      acCounters(h->seat, &rk);
      pthread_mutex_lock(&FoldMu);
      RecMade[h->self] = rk.retained + rk.released;
      RecGone[h->self] = rk.released;
      if (h->self == N - 1 && !h->cutHeld && !h->w.wrapCatch)
        for (e = 0; e < N - 1; ++e)
          if (!(Byz && e == BzSeat) && RecGone[e] && Folded[e] > h->chains)
            h->w.wrapCatch = 1;
      pthread_mutex_unlock(&FoldMu);
    }
    /* -Y -y pP: every seat's cut from its own tick once seat N-1's
     * INITIAL of P is out, each counting its own ticks */
    if (CutAll && CutAtPos && h->cutFrom == ~0u) {
      pthread_mutex_lock(&FoldMu);
      if (CutFrom != ~0u)
        h->cutFrom = acTicks(h->seat);
      pthread_mutex_unlock(&FoldMu);
    }
    /* the positions this seat has let go of the machines of, to the
     * others' threads, each stamped as said */
    if (h->test.left != h->leftSeen) {
      monoNow(&now);
      pthread_mutex_lock(&FoldMu);
      for (; h->leftSeen < h->test.left; ++h->leftSeen)
        if (h->leftSeen < Slots)
          LeftMs[h->self * Slots + h->leftSeen] = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
      Left[h->self] = h->leftSeen;
      pthread_mutex_unlock(&FoldMu);
    }
    /* -x: the cut ends here once its ticks are run, and under -7 once
     * every other correct seat has let go of the machines of the position
     * after the last this seat folded, or all have ended: what a
     * Byzantine seat keeps is its own.  What its socket
     * holds then the cut drops: on the loopback a datagram is queued at
     * its send, so no row said while a position was live comes after
     * (under -V, so the cut drops what is on its way too),
     * but what -O E's network holds for its release */
    if (h->cutHeld && acTicks(h->seat) >= h->cutFrom && acTicks(h->seat) - h->cutFrom >= Cut) {
      pthread_mutex_lock(&FoldMu);
      for (e = 0; e < N - 1 && (!CutPast || Left[e] > h->chains || Ended[e] || (Byz && e == BzSeat))
                  && (!HoldKept || KeptOn || Ended[e])
                  && (!CutRecs || RecMade[e] >= CutRecs || (Byz && e == BzSeat)); ++e)
        ;
      if (e == N - 1) {
        if (CutRecs) {
          for (e = 0; e < N - 1 && (RecGone[e] == 0 || (Byz && e == BzSeat)); ++e)
            ;
          h->w.cutRecHeld = e == N - 1;
        }
        while (Exec ? execTake(h, h->ibuf, 1) >= 0 : recv(h->fd, h->ibuf, DgramMax + 1, 0) >= 0) {
          ++h->w.cut;
          ++h->w.cutDrain;
        }
        h->cutHeld = 0;
        h->cutEnd = acTicks(h->seat);
        monoNow(&now);
        BackMs = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
      }
      pthread_mutex_unlock(&FoldMu);
    }
    /* -w: the seat's work since the last look, slowed */
    if (Slow > 1 && h->self < SlowSeats) {
      clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
      h->slowDebt += (Slow - 1) * (USEC(now) - h->cpuMark);
      if (h->slowDebt >= 1000) {
        slept.tv_sec = h->slowDebt / 1000000;
        slept.tv_nsec = h->slowDebt % 1000000 * 1000;
        nanosleep(&slept, 0);
        h->slowDebt = 0;
      }
      clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
      h->cpuMark = USEC(now);
    }
    monoNow(&now);
    us = MONO(now);
    h->noBufs = 0;
    goto flush;
flushDone:
    /* -I: and on the tick, by the wall, so an idle chain hears it too and
     * a seat gone quiet, which ticks no more, plays on */
    if (Older && us - h->oldUs >= (unsigned long)TickMs * 1000) {
      h->oldUs = us;
      olderPlay(h);
    }
    /* -8: seat 0 says when it keeps an assembly, under the position whose
     * data parts of seat 2's it is cut, and when its framer is held; the
     * hold ends once a send of it is dropped, or every other seat has
     * ended.  Seat 2, a few ticks past folding that position, is frozen
     * until the hold, its re-send toward seat 0 standing as it was */
    if (HoldKept && !h->self) {
      pthread_mutex_lock(&FoldMu);
      if (h->holdSet == 3 && acTestKept(h->seat))
        KeptOn = 1;
      if (h->test.holding)
        HoldOn = 1;
      HeldGone = h->test.heldGone;
      KeptInHand = h->test.keptInHand;
      for (e = 1; e < N && Ended[e]; ++e)
        ;
      pthread_mutex_unlock(&FoldMu);
      if (h->test.heldGone || e == N)
        h->test.holdOff = 1;
    }
    if (HoldKept && h->self == 2 && !h->thawed && h->chains >= 4) {
      struct timespec fz;
      int on;

      if (!h->lateFrz)
        h->lateFrz = acTicks(h->seat) + 4;
      if (acTicks(h->seat) >= h->lateFrz) {
        fz.tv_sec = 0;
        fz.tv_nsec = 100000000L;
        /* the thaw waits for seat 0's hold, or every other seat ended */
        for (;;) {
          if (Exec) {
            h->at = XR_FRZ8;
            goto frozen;
          }
          nanosleep(&fz, 0);
frozen8:
          pthread_mutex_lock(&FoldMu);
          on = HoldOn;
          for (e = 0; e < N && (e == 2 || Ended[e]); ++e)
            ;
          pthread_mutex_unlock(&FoldMu);
          if (on || e == N)
            break;
        }
        h->thawed = 1;
        continue;
      }
    }
    /* -5: seat 0 says when it retains the position, the second, the first
     * being every seat's rotation, has answered seat 1's rows from it and has
     * let those machines go; seat N-1, a few ticks past folding it, is frozen
     * until then */
    if (LatePast && !h->self) {
      struct acCounters lc;

      acCounters(h->seat, &lc);
      if (lc.retained >= 2 && lc.recoverStarts && !acTestKept(h->seat)) {
        pthread_mutex_lock(&FoldMu);
        LateKept = 1;
        pthread_mutex_unlock(&FoldMu);
      }
    }
    if (LatePast && h->self == N - 1 && !h->thawed && h->chains >= 2) {
      struct timespec fz;
      int kept;

      if (!h->lateFrz)
        h->lateFrz = acTicks(h->seat) + 4;
      if (acTicks(h->seat) >= h->lateFrz) {
        fz.tv_sec = 0;
        fz.tv_nsec = 100000000L;
        for (;;) {
          if (Exec) {
            h->at = XR_FRZ5;
            goto frozen;
          }
          nanosleep(&fz, 0);
frozen5:
          pthread_mutex_lock(&FoldMu);
          kept = LateKept;
          for (e = 0; e < N - 1 && Ended[e]; ++e)
            ;
          pthread_mutex_unlock(&FoldMu);
          if (kept || e == N - 1)
            break;
        }
        pthread_mutex_lock(&FoldMu);
        LateBack = 1;
        pthread_mutex_unlock(&FoldMu);
        h->thawed = 1;
        continue;
      }
    }
    /* -b 32768: the seat takes no tick while what it waits on is not
     * there, so its counts wait on its receiver's pace while what it has
     * sent drains and its arrivals are read.  From the chain's last
     * position let go here to its record until it starts a recover leg
     * after it: seat N-1, cut, asks for that position after the
     * record's carry for a seat behind would be spent.  A copy held
     * back on what its receiver holds: until the receiver holds it.
     * Each until the receiver has ended, or every other seat has */
    if ((Byz & 32768) && h->self == BzSeat) {
      struct acCounters lc;
      const struct bzLeg *bl;
      const struct seenAt *sa;
      int met;
      int gone;

      pthread_mutex_lock(&FoldMu);
      for (gone = 1, e = 0; e < N; ++e)
        if (e != BzSeat && !Ended[e])
          gone = 0;
      if (Ended[h->bzWait ? h->bzLeg[h->bzWaitLeg].dest : N - 1])
        gone = 1;
      met = 1;
      if (h->bzWait) {
        bl = h->bzLeg + h->bzWaitLeg;
        for (sa = Seen; sa < Seen + Seens && (sa->seat != bl->dest || memcmp(sa->name, bl->name, CommitSz)); ++sa)
          ;
        met = sa < Seen + Seens;
        if (met && h->bzWait == 2)
          met = sa->desc;
        else
          for (e = 0; met && e < N; ++e)
            if ((bl->sent[e >> 3] >> (e & 7) & 1) && e + 1 != bl->first)
              met = (sa->opened[e >> 3] >> (e & 7) & 1) && (sa->unit[e >> 3] >> (e & 7) & 1);
      }
      if (!gone && met && h->bzWait == 2 && h->bzLeg[h->bzWaitLeg].dest == N - 1)
        RetHold = 1;
      pthread_mutex_unlock(&FoldMu);
      if (gone || met)
        h->bzWait = 0;
      if (h->bzEnd < 2 && h->endPos && h->test.left >= h->endPos) {
        acCounters(h->seat, &lc);
        if (!h->bzEnd) {
          h->bzEnd = 1;
          h->bzStarts = lc.recoverStarts;
        } else if (lc.recoverStarts > h->bzStarts || gone)
          h->bzEnd = 2;
      }
      h->test.tickHeld = h->bzWait || h->bzEnd == 1;
    }
    /* -b 32768: the receiver, once it holds the description, takes no
     * tick until the copies held back for it have met it unproved at
     * each of the three sites, or the Byzantine seat has ended: its legs'
     * counts wait on the sender's next sweep */
    if ((Byz & 32768) && h->self == N - 1) {
      pthread_mutex_lock(&FoldMu);
      h->test.tickHeld = RetHold && !Ended[BzSeat] && (h->test.unprovedAt & 7) != 7;
      pthread_mutex_unlock(&FoldMu);
    }
    /* -O L: seat N-1's let-go held, where another seat's recover leg has a
     * machine here, until a recover leg's INITIAL has met a machine of it
     * at its count, at a position folded, its agreement at its count and
     * so held; or six abandons past the cut's end, so a position a leg's
     * initiator stopped re-sending to holds the window no longer */
    if (LetGo && h->self == N - 1)
      h->test.letGoHeld = !h->test.rcvAgainHeld && (h->cutHeld || !h->cutEnd || acTicks(h->seat) - h->cutEnd < 6UL * Abandon);
    /* -Q: frozen, as a stopped process, from its -y tick on: nothing of
     * the seat runs and the socket's queue fills, the others going on
     * without it */
    if (Freeze && h->self == N - 1 && !h->thawed && acTicks(h->seat) >= h->cutFrom) {
      struct timespec fz;
      unsigned int want;
      unsigned int least;

      pthread_mutex_lock(&FoldMu);
      FrozeAt = h->chains;
      pthread_mutex_unlock(&FoldMu);
      fz.tv_sec = 0;
      fz.tv_nsec = 100000000L;
      /* until the others have let go of the machines of the positions
       * past it, or have all ended short of that: then it ends frozen,
       * as capped, nothing of the seat run and nothing of its socket read */
      for (;;) {
        if (Exec) {
          h->at = XR_FRZQ;
          goto frozen;
        }
        nanosleep(&fz, 0);
frozenQ:
        want = h->chains + Freeze < Count ? h->chains + Freeze : Count;
        pthread_mutex_lock(&FoldMu);
        for (least = ~0u, e = 0; e < N - 1; ++e)
          if (Left[e] < least)
            least = Left[e];
        for (e = 0; e < N - 1 && Ended[e]; ++e)
          ;
        pthread_mutex_unlock(&FoldMu);
        if (least >= want)
          break;
        if (e == N - 1) {
          h->thawed = h->frozeOut = 1;
          waitUs = 0;
          goto capCheck;
        }
      }
      monoNow(&now);
      pthread_mutex_lock(&FoldMu);
      Thawed = 1;
      BackMs = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
      pthread_mutex_unlock(&FoldMu);
      h->thawed = 1;
      h->thawUs = MONO(now);
      continue;
    }
    /* -Q: back within one position of every other seat, how long after
     * the thaw: the returning seat's whole walk */
    if (Freeze && h->self == N - 1 && h->thawed && !h->frozeOut && !Rejoined) {
      unsigned int most;

      pthread_mutex_lock(&FoldMu);
      for (most = 0, e = 0; e < N - 1; ++e)
        if (Folded[e] > most)
          most = Folded[e];
      pthread_mutex_unlock(&FoldMu);
      if (h->chains + 1 >= most) {
        pthread_mutex_lock(&FoldMu);
        RejoinMs = (us - h->thawUs) / 1000;
        Rejoined = 1;
        pthread_mutex_unlock(&FoldMu);
      }
    }
    /* -O F: the framer full the first k turns of every m */
    if (FrmM && h->self == FrmSeat) {
      h->test.frmFull = h->frmTurn < FrmK;
      h->frmTurn = (h->frmTurn + 1) % FrmM;
    }
    waitUs = acWork(h->seat, us);
    /* the seat stopped on its own: its chain's end run */
    if (waitUs < 0 && !h->ended) {
      hEnd(h, 1);
      h->stuck = !h->ended;             /* a quiet seat ticks no more: its cap would never come */
    }
    /* -Z: the pause over, the word the reports could not say is said */
    if (PauseLen && !h->resumed && h->pauseFrom != ~0u && acTicks(h->seat) >= h->pauseFrom
     && (h->pauseTo || acTicks(h->seat) - h->pauseFrom >= PauseLen)) {
      h->resumed = 1;
      hAvail(h);
    }
    if (Pause2Len && h->self != N - 1 && !h->resumed2 && h->pause2From != ~0u
     && acTicks(h->seat) - h->pause2From >= Pause2Len) {
      h->resumed2 = 1;
      monoNow(&now);
      pthread_mutex_lock(&FoldMu);
      if (!Pause2Ms)
        Pause2Ms = (unsigned long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
      pthread_mutex_unlock(&FoldMu);
      hAvail(h);
    }
    /* the operator's word: the stop */
    if ((Exec ? opTake(h->op, word, sizeof (word)) : recv(h->op, word, sizeof (word), 0)) == 1 && word[0] == 'Q')
      goto stopping;
    /* -O E: at its receiver, once released, what its senders held, a
     * datagram a turn as the socket's, before the socket */
    if (h->scene) {
      struct dq *q;

      struct dq **qp;

      pthread_mutex_lock(&FoldMu);
      for (e = 0; e < NScenes && (Scenes[e].to != h->self || !Scenes[e].go); ++e)
        ;
      for (qp = &ScQ, q = 0; e < NScenes && (q = *qp); qp = &q->next) {
        for (e = 0; q->to == h->self && e < NScenes && (!(q->scenes >> e & 1) || Scenes[e].go); ++e)
          ;
        if (e == NScenes)
          break;
      }
      if (q) {
        if (!(*qp = q->next))
          ScQt = qp;
        for (e = 0; e < NScenes; ++e)
          if (q->scenes >> e & 1)
            ++Scenes[e].fed;
      }
      pthread_mutex_unlock(&FoldMu);
      if (q) {
        ++h->w.recv;
        acInput(h->seat, q->b, q->len, us);
        free(q);
        continue;
      }
    }
    fl = sizeof (from);
    if ((n = Exec ? execTake(h, h->ibuf, 0) : recvfrom(h->fd, h->ibuf, DgramMax + 1, 0, (struct sockaddr *)&from, &fl)) >= 0) {
      ++h->w.recv;
      acInput(h->seat, h->ibuf, n, us);
      continue;
    }
    /* -x past the cap: the dead seat ends once every other seat has;
     * so does -O S's stranded seat, which launches nothing past the
     * member it keeps, whatever comes */
    if ((Dead || RefuseEver) && h->self == N - 1 && !h->ended) {
      pthread_mutex_lock(&FoldMu);
      for (e = 0; e < N - 1 && Ended[e]; ++e)
        ;
      pthread_mutex_unlock(&FoldMu);
      h->deadOut = e == N - 1;
    }
    /* the cap: a guard; the seat's end record goes as capped */
capCheck:
    if (((TickCap && acTicks(h->seat) >= TickCap) || h->frozeOut || h->deadOut || h->stuck) && !h->ended) {
      struct acCounters c;

      h->ended = 1;
      pthread_mutex_lock(&FoldMu);
      Ended[h->self] = 1;
      pthread_mutex_unlock(&FoldMu);
      acCounters(h->seat, &c);
      if ((rp = calloc(1, RP_SZ))) {
        rp->hdr.self = h->self;
        rp->hdr.kind = 3;
        rp->hdr.tick = acTicks(h->seat);
        rp->capped = 1;
        rp->launched = h->top;
        rp->unitLen = c.unitMax;
        rp->c = c;
        for (e = 0; e < N; ++e)
          acSeatCounters(h->seat, e, &rp->sc[e]);
        rp->endPos = h->endPos;
        memcpy(rp->head, h->chains ? h->res[h->chains - 1].link : h->genesis, CommitSz);
        memcpy(rp->ir, h->res, Slots * sizeof (*h->res));
        if (!opSend(h->op, &rp, sizeof (rp)))
          free(rp);
      }
    }
    /* the wait: the seat's next due, -L's next deadline, POLLOUT while
     * the socket refuses */
    waitMs = waitUs < 0 ? WAIT_MAX : (waitUs + 999) / 1000;
    if (waitMs > WAIT_MAX)
      waitMs = WAIT_MAX;
    if (h->dq && !h->sendBlocked && !h->noBufs) {
      dueMs = h->dq->due - us > ~0UL / 2 ? 0 : (h->dq->due - us + 999) / 1000;
      if (dueMs < waitMs)
        waitMs = dueMs;
    }
    if (h->noBufs && waitMs > 1)
      waitMs = 1;
    if (Older && waitMs > TickMs)
      waitMs = TickMs;
    /* -V: to the executor, entered again at the wait's end, a
     * datagram's arrival or the operator's word; its wire takes every
     * send */
    /* at the microsecond, as a caller's select waits: a wait rounded
     * up to the ms would hold the framer to a datagram a ms, a host
     * answer no -S declared */
    wu = waitMs * 1000UL;
    if (waitUs >= 0 && (unsigned long)waitUs < wu)
      wu = waitUs;
    if (h->dq && !h->sendBlocked && !h->noBufs && h->dq->due - us <= ~0UL / 2 && h->dq->due - us < wu)
      wu = h->dq->due - us;
    if (Exec) {
      /* a tick held (-b 32768) is a due always past: the thread spins
       * on it as the wall moves, the executor re-reads it each ms */
      if (!wu && h->test.tickHeld)
        wu = 1000;
      h->at = XR_POLL;
      h->wake = ExecT + wu;
      h->wakeAt = h->wakeIn = h->wakeOp = 1;
      return (0);
polled:
      h->sendBlocked = 0;
      continue;
    }
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    FD_SET(h->fd, &rd);
    FD_SET(h->op, &rd);
    if (h->sendBlocked)
      FD_SET(h->fd, &wr);
    tv.tv_sec = wu / 1000000;
    tv.tv_usec = wu % 1000000;
    if (select((h->fd > h->op ? h->fd : h->op) + 1, &rd, &wr, 0, &tv) > 0 && FD_ISSET(h->fd, &wr))
      h->sendBlocked = 0;
  }

  /*
   * The stop, two words.  At the operator's quiet (Q) the seat stops
   * talking -- one whose chain ended is quiet of its own accord
   * already, and one under -E or capped is told -- what its egress
   * framer still holds goes at its pace, and -L's held datagrams with
   * it; then Q goes back.  At the operator's drain (D) what is still in
   * the socket is counted, in flight at the stop, and the counters go
   * up.  So every datagram any seat sent was received, was taken
   * unread by a cut's end, is still in a socket, or is the kernel's
   * loss.
   */
stopping:
  /* the quiet from inside the seat's own call, as ac.h lets a callback
   * call it: the egress hook takes it at the next send of the first
   * pass here; a seat with nothing to send is quieted after that pass */
  h->quietDue = 1;
  h->booted = 2;
  /* -O F: the burst is the loop's; its framer goes at its pace here */
  h->test.frmFull = 0;
  for (;;) {
    monoNow(&now);
    us = MONO(now);
    h->noBufs = 0;
    goto flush;
flushDone2:
    waitUs = acWork(h->seat, us);
    if (h->quietDue) {
      h->quietDue = 0;
      acQuiet(h->seat);
      waitUs = acWork(h->seat, us);
    }
    if (waitUs < 0 && !h->dq)
      break;
    waitMs = h->noBufs ? 1 : waitUs < 0 ? WAIT_MAX : (waitUs + 999) / 1000;
    if (waitMs > WAIT_MAX)
      waitMs = WAIT_MAX;
    if (h->dq && !h->sendBlocked && !h->noBufs) {
      dueMs = h->dq->due - us > ~0UL / 2 ? 0 : (h->dq->due - us + 999) / 1000;
      if (dueMs < waitMs)
        waitMs = dueMs;
    }
    if (Exec) {
      h->at = XR_STOP;
      h->wake = ExecT + waitMs * 1000UL;
      h->wakeAt = 1;
      h->wakeIn = h->wakeOp = 0;
      return (0);
stopPolled:
      h->sendBlocked = 0;
      continue;
    }
    pf[0].fd = h->fd;
    pf[0].events = POLLOUT;
    if (poll(pf, h->sendBlocked ? 1 : 0, waitMs) > 0)
      h->sendBlocked = 0;
  }
  opSend(h->op, "Q", 1);
dWait:
  if (Exec) {
    long t;

    while ((t = opTake(h->op, word, sizeof (word))) > 0 && !(t == 1 && word[0] == 'D'))
      ;
    if (t < 0) {
      h->at = XR_D;
      goto opWait;
    }
  } else
    while ((wl = opRecv(h->op, word, sizeof (word))) && !(wl == 1 && word[0] == 'D'))
      ;
  /* -V: what is on its way to it is in its socket, the executor's */
  while (Exec ? execTake(h, 0, 1) >= 0 : recv(h->fd, h->ibuf, DgramMax + 1, 0) >= 0)
    ++h->w.unread;
  if ((rp = calloc(1, RP_SZ))) {
    rp->hdr.self = h->self;
    rp->hdr.kind = 1;
    acCounters(h->seat, &rp->c);
    for (e = 0; e < N; ++e)
      acSeatCounters(h->seat, e, &rp->sc[e]);
    acTestCounters(h->seat, &rp->ec, &rp->ic);
    rp->w = h->w;
    {
      struct dq *q;

      for (q = h->dq; q; q = q->next)
        ++rp->w.dqLeft;
    }
    memcpy(rp->w.memDone, h->test.memDone, sizeof (rp->w.memDone));
    rp->w.memAgainLeft = h->test.memAgain;
    rp->w.faultDealt = h->test.dealt;
    rp->w.valOther = h->test.valOther;
    rp->w.booked = h->test.booked;
    rp->w.descGone = h->test.descGone;
    rp->w.walkEnd = h->test.walkEnd;
    rp->w.lapseGo = h->lapseGo;
    rp->w.qGrown = h->test.qGrown;
    rp->w.keptGrown = h->test.keptGrown;
    rp->w.replySkipped = h->test.replySkipped;
    rp->w.remakeInHand = h->test.remakeInHand;
    rp->w.letGoStep = h->test.letGoStep;
    rp->w.letGoHand = h->test.letGoHand;
    rp->w.letGoOwed = h->test.letGoOwed;
    rp->w.saidFalse = h->test.saidFalse;
    rp->w.saidAgain = h->test.saidAgain;
    rp->w.pastFirst = h->test.pastFirst;
    rp->w.ownPast = h->test.ownPast;
    rp->w.drained = h->test.drained;
    memcpy(rp->w.sweptSoon, h->test.sweptSoon, sizeof (rp->w.sweptSoon));
    memcpy(rp->w.sweptAgain, h->test.sweptAgain, sizeof (rp->w.sweptAgain));
    rp->w.outPast = h->test.outPast;
    rp->w.firstPast = h->test.firstPast;
    rp->w.owedPast = h->test.owedPast;
    rp->w.lost = h->test.lost;
    rp->w.keptGrownLeave = h->test.keptGrownLeave;
    rp->w.dataBeside = h->test.dataBeside;
    memcpy(rp->w.unlikeHeld, h->test.unlikeHeld, sizeof (rp->w.unlikeHeld));
    rp->w.legReplaced = h->test.legReplaced;
    rp->w.offReplaced = h->test.offReplaced;
    rp->w.searchOther[0] = h->test.searchOther[0];
    rp->w.searchOther[1] = h->test.searchOther[1];
    rp->w.stoppedUnfolded = h->test.stoppedUnfolded;
    rp->w.recDataNone = h->test.recDataNone;
    rp->w.legUnderOther = h->test.legUnderOther;
    rp->w.recValOther = h->test.recValOther;
    rp->w.slotKind = h->test.slotKind;
    rp->w.sigShape = h->test.sigShape;
    rp->w.descAt = h->test.descAt;
    rp->w.unprovedAt = h->test.unprovedAt;
    rp->w.rcvAgain = h->test.rcvAgain;
    rp->w.rcvAgainLive = h->test.rcvAgainLive;
    rp->w.rcvAgainLate = h->test.rcvAgainLate;
    rp->w.rcvAgainHeld = h->test.rcvAgainHeld;
    rp->w.letGoWaits = h->test.letGoWaits;
    rp->w.frmHeld = h->test.frmHeld;
    rp->w.heldOther = h->test.heldOther;
    rp->w.ringPlaced = h->test.ringPlaced;
    rp->w.walkWrap = h->test.walkWrap;
    rp->w.tagPred = h->test.tagPred;
    rp->w.tagBad = h->test.tagBad;
    if (!opSend(h->op, &rp, sizeof (rp)))
      free(rp);
  }

exit:
  acFree(h->seat);
  while (h->dq) {
    struct dq *q;

    q = h->dq;
    h->dq = q->next;
    free(q);
  }
  free(h->ibuf);
  free(h->old);
  for (e = 0; e < SCENES; ++e)
    free(h->scTag[e]);
  free(h->res);
  free(h->hwPrev);
  free(h->addr);
  free(h->byzRow);
  free(h->bzLeg);
  free(h->byzOldPart);
  free(h->byzOldLen);
  free(h->byzOldPos);
  free(h->byzOldAt);
  free(h->byzOldN);
  free(h->byzOldIni);
  free(h->byzOldIniLen);
  free(h->byzOldIniPos);
  if (h->fd >= 0)
    close(h->fd);
  opClose(h->op);
  for (e = 0; e < N; ++e)
    while (h->xin[e]) {
      struct dq *q;

      q = h->xin[e];
      h->xin[e] = q->next;
      free(q);
    }
  if (Exec)
    ExecSeat[h->self] = 0;
  free(h);
  pthread_mutex_lock(&FoldMu);
  ++Freed;
  pthread_cond_signal(&FreedCv);
  pthread_mutex_unlock(&FoldMu);
  return (0);

  /* -V: to the executor, entered again where it left (at): a freeze's
   * wait, the 100 ms the thread sleeps, on the executor's clock; or the
   * operator's word awaited */
frozen:
  h->wake = ExecT + 100000UL;
  h->wakeAt = 1;
  h->wakeIn = h->wakeOp = 0;
  return (0);
opWait:
  h->wakeAt = h->wakeIn = 0;
  h->wakeOp = 1;
  return (0);
}

/*
 * -V: the executor, a turn.  Of the seats that can run, the one whose
 * next event is earliest -- its wait's end, a datagram's arrival at it,
 * the operator's word to it -- and of those at one moment one drawn;
 * the clock moved there and the seat entered where it left.  Bounded,
 * no turn past until: the clock moved there instead.  0 where no seat
 * can run, or bounded none by until
 */
static int
execStep(
  int bounded
 ,unsigned long until
){
  const struct acPar *S;
  struct hseat *h;
  unsigned long t;
  unsigned long bt;
  unsigned int i;
  unsigned int k;
  unsigned int ties;
  int best;
  int has;

  S = &P;
  for (best = -1, bt = 0, ties = 0, i = 0; i < N; ++i) {
    if (!(h = ExecSeat[i]))
      continue;
    has = 0;
    t = 0;
    if (h->wakeOp && opReady(h->op)) {
      t = ExecT;
      has = 1;
    } else {
      if (h->wakeAt) {
        t = h->wake;
        has = 1;
      }
      if (h->wakeIn)
        for (k = 0; k < N; ++k)
          if (h->xin[k] && (!has || h->xin[k]->due - t > ~0UL / 2)) {
            t = h->xin[k]->due;
            has = 1;
          }
    }
    if (!has)
      continue;
    if (t - ExecT > ~0UL / 2)
      t = ExecT;
    if (best < 0 || t - bt > ~0UL / 2) {
      best = i;
      bt = t;
      ties = 1;
    } else if (t == bt && !rndUniform(++ties))
      best = i;
  }
  if (bounded && (best < 0 || until - bt > ~0UL / 2)) {
    best = -1;
    bt = until;
    ExecStill = 0;
  } else if (best < 0)
    return (0);
  else if (bt != ExecT)
    ExecStill = 0;
  else if (++ExecStill >= EXEC_STILL) {
    fprintf(stderr, "-V: %lu turns at %lu.%06lu s, the clock still: seat %d due again at once without end\n",
            ExecStill, ExecS, ExecU, best);
    exit(1);
  }
  /* forward by under half the clock, so the us stay below 2^32 */
  ExecU += bt - ExecT;
  ExecS += ExecU / 1000000UL;
  ExecU %= 1000000UL;
  ExecT = bt;
  if (best < 0)
    return (0);
  ExecCur = h = ExecSeat[best];
  processT(h);
  ExecCur = 0;
  return (1);
}

static int
launchProcess(
  int op
 ,unsigned int self
 ,const struct sockaddr_in *listen
){
  const struct acPar *S;
  struct hseat *h;
  pthread_t pt;

  S = &P;
  if (!(h = calloc(1, sizeof (*h))))
    return (1);
  if (!(h->ibuf = malloc(2 * (DgramMax + 1)))
   || !(h->res = calloc(Slots, sizeof (*h->res)))
   || !(h->hwPrev = calloc(N, sizeof (*h->hwPrev)))
   || !(h->addr = calloc(N, sizeof (*h->addr) + 4 * sizeof (unsigned long) + 1))) {
    free(h->ibuf);
    free(h->res);
    free(h->hwPrev);
    free(h->addr);
    free(h);
    return (1);
  }
  h->geEnd = (unsigned long *)(h->addr + N);
  h->geLast = h->geEnd + N;
  h->lastMem = h->geLast + N;
  h->byzFirst = h->lastMem + N;
  h->geBad = (unsigned char *)(h->byzFirst + N);
  h->op = op;
  h->fd = -1;
  h->self = self;
  h->listen = *listen;
  /* -V: no thread; the seat runs to its first wait, the roster's */
  if (Exec) {
    ExecSeat[self] = h;
    ExecCur = h;
    processT(h);
    ExecCur = 0;
    return (0);
  }
  if (pthread_create(&pt, 0, processT, h)) {
    free(h->ibuf);
    free(h->res);
    free(h->hwPrev);
    free(h->addr);
    free(h);
    return (1);
  }
  pthread_detach(pt);
  return (0);
}

/*------------------------------------------------------------------------*/
/*  main: the operator.  Parse args, deal the mesh and the identities,    */
/*  wire N seats, collect N results, verify agreement and assembly,       */
/*  reconcile the counters, cascade shutdown.                             */
/*------------------------------------------------------------------------*/

int
main(
  int argc
 ,char **argv
){
  int opFd[AC_SEATS];                  /* each seat's link, the operator's end */
  unsigned char quiet[AC_SEATS];       /* the seat said Q */
  struct acPar *S;                     /* the deal's parameters, P */
  unsigned char *mesh;                 /* the deal: N x N pairs (MESH) */
  unsigned char genesis[AC_HASH_MAX];
  struct sockaddr_in listen[AC_SEATS];
  unsigned char *blob[AC_SEATS];
  unsigned char *pub[AC_SEATS];
  unsigned int i;
  unsigned int k;
  unsigned int hc;                     /* -H: where the commit hash's name starts, less one */
  unsigned int igr;                    /* the ingress table dealt, aside while the
                                        * self-checks derive copies of P */
  int opt;
  int exitCode;
  int behind;
  int abandonOwn;                      /* no -A: the harness declares its own */
  int reboot;                          /* -R: a second chain once this one ends */
  int rebooted;                        /* this is the second chain */
  int wasDead;                         /* -R: seat N-1 was dead for the first */
  int sized;                           /* -S ms: a sizing's host answer declared */
  unsigned char next[AC_HASH_MAX];     /* -R: the next chain's genesis, the final hash */

  mesh = 0;
  S = &P;
  Commit = &Suites[2];
  Sign = &Suites[0];
  Kdf = &Suites[2];
  Abandon = 0;                          /* the harness's own declaration, after the patience */
  MlsS = 2;
  /* the library's default, where a long holds its datagram's pace */
  DgramMax = (unsigned long)-1 / 1260 >= 8000000 ? 1232 : 508;
  Knobs.shardDelayUs = -1;
  reboot = rebooted = wasDead = sized = 0;
  memset(next, 0, sizeof (next));
  {
    struct timespec t0;

    monoNow(&t0);
    StartMs = (unsigned long)t0.tv_sec * 1000 + t0.tv_nsec / 1000000;
  }
  while ((opt = getopt(argc, argv, "D:L:B:K:W:m:d:p:r:g:c:u:f:F:H:k:n:s:z:w:v:x:X:U:S:y:T:Z:A:M:P:b:Q:G:O:e:E:J:I:q:o:N:3:4:0:5:6:2789:1:aC:RYitljhV:")) != -1) {
    /* what acSize sized: the bandwidth and the host's answer, the
     * datagram, the count and the blob, the abandon, the retention, the
     * ingress table, the port and the cap, and a sizing's no loss, no
     * delay and its 256 signings a key (-D 0, -L 0, -s 8); every other
     * option, and -u's :k, -M's :start and :ek and -S's k:m, sets a knob
     * a seat derives, a suite acSize does not run, the idle seat, the
     * end's form or the trace, or injects a fault, a loss, a delay, a
     * cut, a hold, a ring's placement or a scene */
    if (!strchr("WSpcuFnAMmDLs", opt))
      Disturbed = 1;
    if (!strchr("WSpcuFnAMmDLsV", opt))
      Shaken = 1;
    switch (opt) {
    case 'D':
      if ((DropPct = atoi(optarg)))
        Disturbed = 1;
      break;
    case 'L':
      {
        char *c;

        /* ms, then :f for every datagram at ms, then :n with every
         * seat's ingress table n entries */
        DelayMs = strtoul(optarg, &c, 10);
        if (DelayMs || *c)
          Disturbed = 1;
        if ((DelayFixed = c[0] == ':' && c[1] == 'f'))
          c += 2;
        if (*c && (*c != ':' || (IgrTable = strtoul(c + 1, &c, 10)) < 2 || IgrTable > 256 || *c))
          goto usage;
      }
      break;
    case 'B':
      BurstLen = atoi(optarg);
      break;
    case 'K':
      BurstDrop = atoi(optarg);
      break;
    case 'W':
      BwLimit = atoi(optarg);
      break;
    case 'd':
      Knobs.shardDelayUs = atoi(optarg);
      break;
    case 'p':
      BasePort = atoi(optarg);
      break;
    case 'r':
      {
        unsigned long tk;
        unsigned long lg;
        char *c;

        /* digits alone, each within what an unsigned int holds */
        lg = 0;
        errno = 0;
        if (*optarg < '0' || *optarg > '9' || !(tk = strtoul(optarg, &c, 10)) || tk > (unsigned int)-1
         || (*c == ':' && (c[1] < '0' || c[1] > '9' || (lg = strtoul(c + 1, &c, 10)) < tk || lg > (unsigned int)-1))
         || *c || errno) {
          fprintf(stderr, "-r tick[:legs]: a tick > 0, the retry cadence, and the exchange legs' a tick at least, ms\n");
          return (1);
        }
        Knobs.tickMs = tk;
        Knobs.legTickMs = lg;
      }
      break;
    case 'g':
      Knobs.patience = atoi(optarg);
      break;
    case 'c':
      TickCap = atoi(optarg);
      break;
    case 'u':
      {
        char *c;

        /* 0 is a message: the huffman stream of nothing is not nothing */
        BlobLen = strtoul(optarg, &c, 10);
        if ((BlobRaw = *c == 'r'))
          ++c;
        if (*c && (*c != ':' || !(LongAt = strtoul(c + 1, &c, 10)) || *c))
          goto usage;
        if (LongAt)
          Disturbed = 1;
      }
      break;
    case 'f':
      Fault = atoi(optarg);
      PoolHold = Fault == AC_FAULT_POOLS && !strcmp(optarg, "13:h") ? 1 : Fault == AC_FAULT_POOLS && !strcmp(optarg, "13:w") ? 2 : 0;
      PoolInit = Fault == AC_FAULT_POOLS && !strcmp(optarg, "13:i");
      PoolSame = Fault == AC_FAULT_POOLS && !strcmp(optarg, "13:o");
      if (Fault < AC_FAULT_SHARD || Fault > AC_FAULT_EMPTY) {
        fprintf(stderr, "-f needs 1 (shard), 2 (share), 3 (geometry), 4 (ciphertext), 5 (salted shares), 6 (padding), 7 (two-faced), 8 (split), 9 (a shard and a share), 10 (one apex at two slots), 11 (the second payload at the first's slot), ");
        fprintf(stderr, "12 (the third payload at the first's slot), 13 (two values for one position), 14 (one header under both keys), 15 (the payload at slot 0), 16 (a second rotation of the first context), 17 (its rotation presented again)\n");
        fprintf(stderr, "or 18 (a payload of the empty message)\n");
        return (1);
      }
      break;
    case 'F':
      DgramMax = atoi(optarg);
      if (!DgramMax) {
        fprintf(stderr, "-F needs a datagram size\n");
        return (1);
      }
      break;
    case 'H':
    case 'k':
      /* -H sign[:commit], -k kdf */
      for (hc = 0; optarg[hc] && optarg[hc] != ':'; ++hc)
        ;
      for (i = 0; i < sizeof (Suites) / sizeof (Suites[0])
       && (strncmp(Suites[i].name, optarg, hc) || Suites[i].name[hc]); ++i)
        ;
      if (i == sizeof (Suites) / sizeof (Suites[0])
       || (opt == 'H' && !Suites[i].h) || (opt == 'k' && optarg[hc])) {
        fprintf(stderr, "-%c %s: not a %shash here\n", opt, optarg,
                opt == 'H' ? "power-of-two " : "");
        return (1);
      }
      if (opt == 'k') {
        Kdf = &Suites[i];
        break;
      }
      Sign = &Suites[i];
      if (!optarg[hc])
        break;
      for (i = 0; i < sizeof (Suites) / sizeof (Suites[0])
       && strcmp(Suites[i].name, optarg + hc + 1); ++i)
        ;
      if (i == sizeof (Suites) / sizeof (Suites[0]) || !Suites[i].h) {
        fprintf(stderr, "-H %s: not a power-of-two hash here\n", optarg);
        return (1);
      }
      Commit = &Suites[i];
      break;
    case 'n':
      Count = atoi(optarg);
      break;
    case 's':
      if ((MlsS = atoi(optarg)) != 8)
        Disturbed = 1;
      break;
    case 'z':
      if (!strcmp(optarg, "l"))
        LoseOnce = 1;
      else
        Lag = atoi(optarg);
      break;
    case 'w':
      Slow = atoi(optarg);
      break;
    case 'v':
      SlowSeats = atoi(optarg);
      break;
    case 'x':
      {
        char *c;

        /* rK: until every other seat has made K records, a state */
        CutRecs = 0;
        if (optarg[0] == 'r') {
          unsigned long k;

          if (optarg[1] < '0' || optarg[1] > '9' || !(k = strtoul(optarg + 1, &c, 10)) || *c || k >= ~0u)
            goto usage;
          CutRecs = k;
          Cut = 1;                      /* held past its first tick by cutHeld, below */
          break;
        }
        /* ticks, then :l for the live machines' re-sends alone */
        Cut = strtoul(optarg, &c, 10);
        if (*optarg < '0' || *optarg > '9' || (*c && (c[0] != ':' || c[1] != 'l' || c[2])))
          goto usage;
        if (*c)
          CutLive = 1;
      }
      break;
    case 'X':
      CutEgr = atoi(optarg);
      break;
    case '7':
      CutPast = 1;
      break;
    case '8':
      HoldKept = 1;
      break;
    case 'U':
      {
        char *c;

        /* r: until seat N-1's first record goes to the retention */
        if (optarg[0] == 'r' && !optarg[1]) {
          CutUnit = ~0u;
          CutUnitRec = 1;
          break;
        }
        CutUnitRec = 0;
        CutUnit = strtoul(optarg, &c, 10);
        if (*optarg < '0' || *optarg > '9' || (*c && (c[0] != ':' || c[1] != 'l' || c[2])))
          goto usage;
        if (*c)
          CutLive = 1;
      }
      break;
    case 'q':
      CutAgr = atoi(optarg);
      break;
    case 'j':
      LateDist = 1;
      break;
    case 'o':
      /* ticks, or w: past seat 1's word, held with seat 0's record */
      if ((LapseWord = optarg[0] == 'w' && !optarg[1]))
        LapseAt = 1;
      else if ((LapseAt = atoi(optarg)) < 1 || optarg[strspn(optarg, "0123456789")])
        goto usage;
      break;
    case 'l':
      TagAudit = 1;
      break;
    case 'e':
      {
        char *c;

        Step = strtoul(optarg, &c, 10);
        if (*c && (*c != ':' || c[1] != 'p' || c[2]))
          goto usage;
        EndInAsk = *c == ':';
      }
      break;
    case 'E':
      Callers = atoi(optarg);
      break;
    case 'O':
      if (optarg[0] == 'm' && !optarg[1]) {
        MemOnce = 1;
        break;
      }
      if (optarg[0] == 'm' && optarg[1] == ':') {
        char *e;

        MemOnce = 1;
        MemPath = strtoul(optarg + 2, &e, 10);
        if (*e != ':' || MemPath >= AC_MEM_MAKE)
          goto usage;
        MemSite = strtoul(e + 1, &e, 10) + 1;
        if ((*e && *e != ':') || MemSite > 8 * sizeof (Knobs.memDone[0]))
          goto usage;
        if (*e) {
          if (e[1] < '0' || e[1] > '9' || !(Knobs.memAgain = strtoul(e + 1, &e, 10)) || *e)
            goto usage;
          Knobs.memAgainP = MemPath;
          Knobs.memAgainK = MemSite - 1;
          MemAgain = Knobs.memAgain;
        }
        break;
      }
      if (optarg[0] == 'b' && optarg[1] == ':') {
        unsigned long ul;
        char *e;

        if (optarg[2] < '0' || optarg[2] > '9' || (ul = strtoul(optarg + 2, &e, 10)) >= AC_SEATS || *e)
          goto usage;
        BzPick = ul + 1;
        break;
      }
      if (optarg[0] == 'w' && optarg[1] == ':') {
        unsigned long ul;
        char *e;

        if (optarg[2] < '0' || optarg[2] > '9' || (ul = strtoul(optarg + 2, &e, 10)) >= AC_SEATS || *e)
          goto usage;
        MemSeat = ul;
        MemSeatSet = 1;
        break;
      }
      if (optarg[0] == 'c' && optarg[1] == ':') {
        struct timespec t0;
        char *c;

        /* seconds, or ticks of the run's tick (t), set past the derivation */
        if (optarg[2] < '0' || optarg[2] > '9')
          goto usage;
        ClockAt = strtoul(optarg + 2, &c, 10);
        if ((ClockTicks = *c == 't'))
          ++c;
        if (*c)
          goto usage;
        /* the wrap inside the clock's own range, so the seats' clock
         * (mod 2^bits us) and the judge's ms read the same moment */
        if (!ClockTicks && ClockAt > ~0UL / 1000000) {
          fprintf(stderr, "-O c:%lu passes what an unsigned long holds in us (%lu s)\n", ClockAt, ~0UL / 1000000);
          return (1);
        }
        monoNow(&t0);
        ClockT0 = USEC(t0);
        ClockT0Ms = (unsigned long)t0.tv_sec * 1000 + t0.tv_nsec / 1000000;
        ClockOff = 0UL - ClockT0 - ClockAt * 1000000UL;
        ClockSet = 1;
        break;
      }
      if (optarg[0] == 'i' && !optarg[1]) {
        MemMake = 1;
        break;
      }
      if (optarg[0] == 'H' && !optarg[1]) {
        HoldIdle = 1;
        break;
      }
      if (optarg[0] == 'L' && !optarg[1]) {
        LetGo = 1;
        break;
      }
      if (optarg[0] == 'F' && optarg[1] == ':') {
        unsigned long ul;
        char *e;

        if (optarg[2] < '0' || optarg[2] > '9' || (ul = strtoul(optarg + 2, &e, 10)) >= AC_SEATS || *e != ':')
          goto usage;
        FrmSeat = ul;
        if (e[1] < '0' || e[1] > '9' || !(ul = strtoul(e + 1, &e, 10)) || ul > 1000000 || *e != ':')
          goto usage;
        FrmM = ul;
        if (e[1] < '0' || e[1] > '9' || !(ul = strtoul(e + 1, &e, 10)) || ul >= FrmM || *e)
          goto usage;
        FrmK = ul;
        break;
      }
      if (optarg[0] == 'E' && optarg[1] == ':') {
        /* F:T:C:K:V:X:P:[S,]e[m][@s[/q]][:p[m]], - for any in F, C, K, V and X */
        static const char cl[] = "adlr";
        static const char kd[] = "ierb";
        static const char pt[] = "sdn";
        unsigned long ul;
        const char *s;
        char *f[10];
        char *e;
        struct scene *sc;
        char *sp[3];
        unsigned int nf;
        unsigned int q;
        unsigned int k;
        unsigned int m;

        for (nf = 0, e = optarg + 2; nf < sizeof (f) / sizeof (f[0]); ) {
          f[nf++] = e;
          if (!(e = strchr(e, ':')))
            break;
          *e++ = 0;
        }
        if (nf < 8 || nf > 9 || NScenes == SCENES)
          goto usage;
        sc = Scenes + NScenes;
        for (q = 0; q < 4; ++q) {
          s = f[q == 0 ? 0 : q == 1 ? 1 : q == 2 ? 5 : 6];
          if (s[0] == '-' && !s[1] && (q == 0 || q == 2))
            ul = AC_SEATS;
          else if (s[0] < '0' || s[0] > '9' || (ul = strtoul(s, &e, 10)) >= (q == 3 ? 0x10000UL : AC_SEATS) || *e)
            goto usage;
          switch (q) {
          case 0:  sc->from = ul; break;
          case 1:  sc->to = ul; break;
          case 2:  sc->x = ul; break;
          default: sc->pos = ul; break;
          }
        }
        sc->cls = f[2][0] == '-' ? -1 : f[2][0] && strchr(cl, f[2][0]) ? strchr(cl, f[2][0]) - cl : -2;
        sc->kind = f[3][0] == '-' ? -1 : f[3][0] && strchr(kd, f[3][0]) ? strchr(kd, f[3][0]) - kd : -2;
        sc->val = f[4][0] == '-' ? -1 : f[4][0] && strchr(pt, f[4][0]) ? strchr(pt, f[4][0]) - pt : -2;
        if (sc->cls < -1 || sc->kind < -1 || sc->val < -1 || f[2][1] || f[3][1] || f[4][1]
         || (sc->val >= 0 && sc->kind != BRACHA87_BESIDE))
          goto usage;
        /* the start, where a comma splits the field, the release and the
         * proof: each a letter and its member if not the scene's; the
         * start and the release the seat whose trace says it if not the
         * receiver, and the position its line is at if not the scene's */
        sc->by = sc->stBy = sc->to;
        sc->evAt = sc->stAt = sc->pos;
        sp[0] = (e = strchr(f[7], ',')) ? f[7] : 0;
        if (e)
          *e++ = 0;
        sp[1] = e ? e : f[7];
        sp[2] = nf == 9 ? f[8] : 0;
        sc->started = !sp[0];
        for (k = 0; k < 3; ++k) {
          if (!sp[k])
            continue;
          for (q = 0; q < sizeof (ScEvs) / sizeof (ScEvs[0]) && ScEvs[q].c != sp[k][0]; ++q)
            ;
          if (q == sizeof (ScEvs) / sizeof (ScEvs[0]))
            goto usage;
          ul = sc->x;
          e = sp[k] + 1;
          if (*e >= '0' && *e <= '9' && (!strchr(ScEvs[q].s, '%') || (ul = strtoul(e, &e, 10)) >= AC_SEATS))
            goto usage;
          if (ul == AC_SEATS && strchr(ScEvs[q].s, '%'))
            goto usage;
          m = ul;
          if (k < 2 && *e == '@') {
            unsigned long by;

            if (e[1] < '0' || e[1] > '9' || (by = strtoul(e + 1, &e, 10)) >= AC_SEATS)
              goto usage;
            if (k)
              sc->by = by;
            else
              sc->stBy = by;
            if (*e == '/') {
              if (e[1] < '0' || e[1] > '9' || (by = strtoul(e + 1, &e, 10)) >= 0x10000UL)
                goto usage;
              if (k)
                sc->evAt = by;
              else
                sc->stAt = by;
            }
          }
          if (*e)
            goto usage;
          switch (k) {
          case 0:  sc->stM = m; sprintf(sc->st, ScEvs[q].s, m, m); break;
          case 1:  sc->evM = m; sprintf(sc->ev, ScEvs[q].s, m, m); break;
          default: sc->pfM = m; sprintf(sc->proof, ScEvs[q].s, m, m); break;
          }
        }
        ScQt = &ScQ;
        ++NScenes;
        break;
      }
      if (optarg[0] == 'q' && optarg[1] == ':') {
        if (!(Knobs.qCap = atoi(optarg + 2)))
          goto usage;
        break;
      }
      if (optarg[0] == 'h' && optarg[1] == ':') {
        if (!(HufShort = atoi(optarg + 2)))
          goto usage;
        break;
      }
      if (optarg[0] == 'J' && !optarg[1]) {
        PlayBack = 1;
        break;
      }
      if (optarg[0] == 'Y' && !optarg[1]) {
        SayFalse = 1;
        break;
      }
      if (optarg[0] == 'Q' && !optarg[1]) {
        QuietLeg = 1;
        break;
      }
      if (optarg[0] == 'Q' && optarg[1] == ':' && optarg[2] == 'e' && !optarg[3]) {
        QuietLeg = 2;
        break;
      }
      if (optarg[0] == 'Q' && optarg[1] == ':') {
        if (!(QuietAsk = atoi(optarg + 2)))
          goto usage;
        break;
      }
      if (optarg[0] == 'k' && optarg[1] == ':') {
        if (!(Knobs.keptFirst = atoi(optarg + 2)))
          goto usage;
        break;
      }
      if (optarg[0] == 'n' && optarg[1] == ':') {
        const char *c;
        const char *f;

        if (!optarg[2])
          goto usage;
        for (c = optarg + 2; *c; ++c) {
          if (!(f = strchr(NeedSet, *c)))
            goto usage;
          Need |= 1u << (f - NeedSet);
        }
        break;
      }
      if ((optarg[0] != 's' && optarg[0] != 'S' && optarg[0] != 'p') || optarg[1] != ':')
        goto usage;
      RefuseEver = optarg[0] == 'S';
      RefuseAt = optarg[0] == 'p';
      Refuse = atoi(optarg + 2) + 1;
      break;
    case 'y':
      if (*optarg == 'e' && !optarg[1]) {
        CutAtEnd = 1;
        CutFrom = ~0u;
      } else if (*optarg == 'p') {
        char *c;

        if (optarg[1] < '0' || optarg[1] > '9' || (CutAtPos = strtoul(optarg + 1, &c, 10)) < 2 || *c)
          goto usage;
        CutFrom = ~0u;
      } else
        CutFrom = atoi(optarg);
      break;
    case 'T':
      {
        char *c;

        /* ms=pairs/ms=pairs...: each phase's start and its links; or
         * every start Nt, N ticks of the run's tick, set past it */
        for (c = optarg, NLinks = 0, LinkTicks = 0; *c; ++NLinks) {
          if (NLinks == sizeof (LinkAt) / sizeof (LinkAt[0]) || *c < '0' || *c > '9')
            goto usage;
          LinkAt[NLinks] = strtoul(c, &c, 10);
          if (!NLinks)
            LinkTicks = *c == 't';
          if (LinkTicks && *c++ != 't')
            goto usage;
          if (*c++ != '=' || (NLinks && LinkAt[NLinks] < LinkAt[NLinks - 1]))
            goto usage;
          memset(LinkOk[NLinks], 0, sizeof (LinkOk[0]));
          if (*c == '*') {
            memset(LinkOk[NLinks], 1, sizeof (LinkOk[0]));
            ++c;
          } else
            for (; c[0] >= '0' && c[0] <= '9' && c[1] >= '0' && c[1] <= '9'; c += 2)
              LinkOk[NLinks][(c[0] - '0') * 10 + c[1] - '0'] = 1;
          if (*c == '/')
            ++c;
          else if (*c)
            goto usage;
        }
      }
      break;
    case 'Q':
      Freeze = atoi(optarg);
      break;
    case 'G':
      RcvBuf = atoi(optarg);
      break;
    case '9':
      PushEvery = atoi(optarg);
      break;
    case '1':
      DescHold = atoi(optarg);
      break;
    case 'Y':
      CutAll = 1;
      break;
    case 'Z':
      /* from, a tick or fK the seat's own fold of position K, then :len,
       * ticks or fK the seat's own fold of position K; each within an
       * unsigned int */
      {
        char *c;
        unsigned long from;
        unsigned long len;

        c = optarg + (*optarg == 'f');
        from = len = 0;
        if (PauseLen) {
          if (Pause2Len) {
            fprintf(stderr, "-Z is given twice at most\n");
            return (1);
          }
          if (*optarg != 'f' || !(from = strtoul(c, &c, 10)) || from >= ~0u || *c != ':' || c[1] < '0' || c[1] > '9'
           || !(len = strtoul(c + 1, &c, 10)) || len >= ~0u || *c) {
            fprintf(stderr, "-Z given again needs fK:len, K above 0, len above 0 ticks\n");
            return (1);
          }
          Pause2At = from;
          Pause2Len = len;
          break;
        }
        PauseToPos = PauseAtPos = 0;
        if (*c < '0' || *c > '9' || (from = strtoul(c, &c, 10)) >= ~0u || *c != ':' || (*optarg == 'f' && !from))
          c = 0;
        else if (c[1] == 'f') {
          /* from tick 0 or a fold: a later tick could come past K's fold,
           * the pause then never taken */
          if (c[2] < '0' || c[2] > '9' || !(len = strtoul(c + 2, &c, 10)) || len >= ~0u || *c
           || (*optarg == 'f' ? len <= from : from != 0))
            c = 0;
        } else if (c[1] < '0' || c[1] > '9' || !(len = strtoul(c + 1, &c, 10)) || len >= ~0u || *c)
          c = 0;
        if (!c) {
          fprintf(stderr, "-Z needs from:len, from a tick or fK (K above 0), len above 0 ticks or fK past from's K"
                  " (from 0 or fK for an fK end), each within an unsigned int\n");
          return (1);
        }
        if (*optarg == 'f') {
          PauseAtPos = from;
          PauseFrom = ~0u;
        } else
          PauseFrom = from;
        if (strchr(optarg, ':')[1] == 'f') {
          PauseToPos = len;
          PauseLen = ~0u;
        } else
          PauseLen = len;
      }
      break;
    case 'C':
      if ((Censor = atoi(optarg)) < 1 || Censor > 2) {
        fprintf(stderr, "-C is 1 (seat 0 sends seat N-1 nothing of its own) or 2 (and seat 2 no exchange part of seat 0's)\n");
        return (1);
      }
      break;
    case 'S':
      /* ms alone the host's answer, k:m the split */
      if (!strchr(optarg, ':')) {
        unsigned long ms;
        unsigned long row;
        char *c;

        /* the last -S of the line stands */
        errno = 0;
        row = 0;
        if (*optarg < '0' || *optarg > '9' || (ms = strtoul(optarg, &c, 10), *c && *c != '/') || errno
         || ms > (unsigned int)-1 || (*c && (c[1] < '0' || c[1] > '9' || (row = strtoul(c + 1, &c, 10), *c) || errno
                                             || row > (unsigned int)-1))) {
          fprintf(stderr, "-S needs ms[/ms], the host's answer and its answer to a row, 0 or more within an unsigned"
                          " int, or k:m, both above 0\n");
          return (1);
        }
        SizeRowMs = row;
        SizeMs = ms;
        sized = 1;
        break;
      }
      Disturbed = 1;
      if (sscanf(optarg, "%u:%u", &SplitK, &SplitM) != 2 || !SplitK || !SplitM) {
        fprintf(stderr, "-S needs ms, the host's answer, 0 or more within an unsigned int, or k:m, both above 0\n");
        return (1);
      }
      break;
    case 'A':
      Abandon = atoi(optarg);
      break;
    case 'M':
      {
        char *e;

        RingStart = RingEnd = 0;
        /* [k[/d]]r: k/d records of the longest, recMax, once derived */
        RetainNum = RetainDen = 1;
        e = optarg;
        if (*e >= '0' && *e <= '9')
          RetainNum = strtoul(e, &e, 10);
        if (*e == '/' && e > optarg && e[1] >= '0' && e[1] <= '9')
          RetainDen = strtoul(e + 1, &e, 10);
        if ((RetainRec = *e == 'r')) {
          if (!RetainNum || !RetainDen || RetainNum < RetainDen || RetainNum > 1000 || RetainDen > 1000) {
            fprintf(stderr, "-M k/dr needs k/d records of the longest, at least one, k and d at most 1000\n");
            return (1);
          }
          ++e;
          Retention = 0;
        } else if (*optarg >= '0' && *optarg <= '9')
          Retention = strtoul(optarg, &e, 10);
        else {
          fprintf(stderr, "-M needs bytes or k/dr\n");
          return (1);
        }
        if (*e == ':' && e[1] == 'e') {
          if (e[2] < '0' || e[2] > '9' || (RingEnd = strtoul(e + 2, &e, 10)) >= ~0UL || *e
           || (!RetainRec && ++RingEnd > Retention) || (RetainRec && !++RingEnd)) {
            fprintf(stderr, "-M bytes:ek needs k below bytes\n");
            return (1);
          }
        } else if ((!RetainRec && (*optarg < '0' || *optarg > '9'))
         || (*e && (*e != ':' || e[1] < '0' || e[1] > '9'
                    || !(RingStart = strtoul(e + 1, &e, 10)) || *e || (!RetainRec && RingStart >= Retention)))) {
          fprintf(stderr, "-M needs bytes or k/dr, or either :start with start above 0 and below the retention, or :ek\n");
          return (1);
        }
      }
      if (RingStart || RingEnd)
        Disturbed = 1;
      RetainSet = 1;
      break;
    case 'm':
      {
        char *e;
        unsigned long v;

        v = strtoul(optarg, &e, 10);
        if (*optarg < '0' || *optarg > '9' || *e || v > (unsigned int)-1) {
          fprintf(stderr, "-m needs the ingress table's entries, 0 for its floor\n");
          return (1);
        }
        P.igrTable = v;
      }
      break;
    case 'i':
      Idle = 1;
      break;
    case 'b':
      Byz = atoi(optarg);
      if (!Byz || Byz > 8388607 || ((Byz & 2097152) && Byz != 2097152) || ((Byz & 128) && (Byz & 6144)) || ((Byz & 32768) && !(Byz & 2048))
       || ((Byz & 1048576) && (Byz & 262144))) {
        fprintf(stderr, "-b needs a mask 1..8388607: 1 no annotations, 2 random names on the agreement rows, 4 the own INITIAL under the genesis, 8 a sign part byte, 16 a data part byte, 32 a unit's part a byte short, 64 a description rewritten,\n");
        fprintf(stderr, "  128 a proof that fails, 256 tags of shapes no correct seat sends, 512 its rows of classes 1-3 under a value a bit off, 1024 echoes of broadcasts their receivers have not begun, 2048 a proof that fails on a row's later copies, 4096 one that fails on its recover legs' data parts and descriptions, neither with 128, 8192 a noop's or rotation's sign part as a data part, 16384 frames under no sender or shorter than their proof,\n");
        fprintf(stderr, "  32768 with 2048 its recover legs to a seat on a schedule from what that seat holds of them, 65536 another position's noop first on a recover leg,\n");
        fprintf(stderr, "  131072 every fourth echo padded to two shards, 262144 its own value's data parts in turn a byte off and its legs' a byte short,\n");
        fprintf(stderr, "  524288 every other INITIAL to a seat of an exchange leg of X's, or of its own value, as its first sign part of X's two positions back or more, once the seat is there;\n");
        fprintf(stderr, "    with -f 7 or 15 and -2, at N-2 beside the dealer, its exchange legs alone, each replayed: the old INITIAL, then the part\n");
        fprintf(stderr, "  1048576 every other noop or rotation sign part of its own value broadcast as a data part, not with 262144\n");
        fprintf(stderr, "  2097152, alone, nothing but its agreement rows, and those under the records each seat holds, oldest first\n");
        fprintf(stderr, "  4194304 its descriptions to seat N-1 under one name nobody mints\n");
        return (1);
      }
      break;
    case 'J':
      Copies = atoi(optarg);
      break;
    case 'I':
      {
        char *c;

        Older = strtoul(optarg, &c, 10);
        if (*c && (*c != ':' || strcmp(c + 1, "s")))
          goto usage;
        OlderStopped = *c == ':';
      }
      break;
    case 'h':
      OlderRcv = 1;
      break;
    case 'N':
      StrandAt = atoi(optarg);
      break;
    case '3':
      OwnOnly = atoi(optarg);
      break;
    case '4':
      {
        char *c;

        NoDesc = strtoul(optarg, &c, 10);
        if (*c && strcmp(c, ":e") && strcmp(c, ":a"))
          goto usage;
        NoDescEnd = *c && c[1] == 'e';
        NoDescAsk = *c && c[1] == 'a' ? 0 : 2;
      }
      break;
    case '0':
      if (!(DescWait = atoi(optarg))) {
        fprintf(stderr, "-0 needs a count of descriptions said before they wait\n");
        return (1);
      }
      break;
    case '5':
      if ((LatePast = atoi(optarg)) < 1 || LatePast > 2) {
        fprintf(stderr, "-5 is 1 (dealt nothing until back) or 2 (dealt no data part until back)\n");
        return (1);
      }
      break;
    case '6':
      HoldTo = atoi(optarg);
      break;
    case '2':
      BzSeat = 2;                       /* N - 2 or -O b's, once N is known */
      break;
    case 'a':
      Accomplice = 1;
      break;
    case 'R':
      reboot = 1;
      break;
    case 'P':
      if (atoi(optarg) < 1 || atoi(optarg) > 85) {
        fprintf(stderr, "-P phases is 1..85\n");
        return (1);
      }
      Knobs.rounds = 3 * atoi(optarg);
      break;
    case 't':
      Trace = 1;
      break;
    case 'V':
      {
        char *ve;
        unsigned long sd;
        unsigned long z;
        unsigned int k;

        /* the seed, then the jitter's most, us */
        if (*optarg < '0' || *optarg > '9')
          goto usage;
        errno = 0;
        sd = strtoul(optarg, &ve, 10);
        ExecJitter = 0;
        if (*ve == ':') {
          if (ve[1] < '0' || ve[1] > '9')
            goto usage;
          ExecJitter = strtoul(ve + 1, &ve, 10);
        }
        /* each bound the same at every word size: the draws are 32 bits */
        if (*ve || errno || sd > 0xffffffffUL || ExecJitter > 0x3fffffffUL) {
          fprintf(stderr, "-V seed[:jitter]: a seed of 32 bits, the jitter in us\n");
          return (1);
        }
        /* its draws' state from the seed, a word at a time (splitmix32) */
        for (k = 0; k < 4; ++k) {
          sd = (sd + 0x9e3779b9UL) & 0xffffffffUL;
          z = sd;
          z = ((z ^ z >> 16) * 0x85ebca6bUL) & 0xffffffffUL;
          z = ((z ^ z >> 13) * 0xc2b2ae35UL) & 0xffffffffUL;
          ExecX[k] = z ^ z >> 16;
        }
        if (!(ExecX[0] | ExecX[1] | ExecX[2] | ExecX[3]))
          ExecX[0] = 1;
        Exec = 1;
      }
      break;
    default:
      goto usage;
    }
  }

  /* -V: one thread, so nothing that is a socket's, a thread's processor
   * or the wall's; the run's start, and -O c's, the executor's clock */
  if (Exec) {
    struct timespec t0;

    if (RcvBuf || Slow > 1 || reboot) {
      fprintf(stderr, "-V runs no socket, thread or wall clock: not with -G, -w or -R\n");
      return (1);
    }
    monoNow(&t0);
    StartMs = (unsigned long)t0.tv_sec * 1000 + t0.tv_nsec / 1000000;
    if (ClockSet) {
      ClockT0 = USEC(t0);
      ClockT0Ms = StartMs;
      if (!ClockTicks)
        ClockOff = 0UL - ClockT0 - ClockAt * 1000000UL;
    }
  }
  if (argc - optind < 2)
    goto usage;
  if (!BwLimit) {
    fprintf(stderr, "-W is required: UDP has no back pressure, so every seat paces to the declared bandwidth\n");
    goto usage;
  }
  if (BurstLen && (!DropPct || DropPct >= BurstDrop)) {
    fprintf(stderr, "-B needs 0 < -D < -K: the steady loss -D is shaped into bursts that drop -K\n");
    goto usage;
  }
  N = atoi(argv[optind++]);
  MaxByz = atoi(argv[optind++]);
  if (N < 3 || N > AC_SEATS || MaxByz > (N - 1) / 3 || (NLinks && N > 10)) {
    fprintf(stderr, "need 3 <= N <= %u and N > 3t (got N=%u t=%u)\n",
      AC_SEATS, N, MaxByz);
    return (1);
  }
  if (Count < 1) {
    fprintf(stderr, "-n needs at least 1 instance\n");
    return (1);
  }
  /* the positions a seat's reports are kept for: the last seat's call,
   * then room for the end, at most one value of each seat's signed
   * before its call and one that carries it, twice over */
  Slots = QUOTA(N - 1) + 2 * N + 2;
  if (Callers < N)
    StopAt = Slots;
  if (!(FoldMs = calloc(AC_SEATS * Slots, sizeof (*FoldMs)))
   || !(LeftMs = calloc(AC_SEATS * Slots, sizeof (*LeftMs)))
   || !(HwAt = calloc(N * Slots, sizeof (*HwAt)))) {
    fprintf(stderr, "no memory\n");
    return (1);
  }
  if (MlsS < 1 || MlsS > 8) {
    fprintf(stderr, "-s needs 1..8: a context signs its rotation and at least one payload\n");
    return (1);
  }
  if (AC_FAULT_SIGNING(Fault) && Count >= 1u << MlsS) {
    /* -f 7, -f 15: the dealer spends slot 0 on its apex and never
     * rotates, so it must not reach its switch; -f 8: it spends a slot of the
     * successor, which the switch would sign at again */
    fprintf(stderr, "-f %d needs -n below %u, the dealer's switch\n", Fault, 1u << MlsS);
    return (1);
  }
  if ((Fault == AC_FAULT_SPLIT || Fault == AC_FAULT_TWOKEY) && (MlsS < 2 || Count < 3)) {
    fprintf(stderr, "-f %d needs -s 2 or more and -n 3 or more: the dealer's second payload, its rotation folded everywhere\n", Fault);
    return (1);
  }
  if (DescWait && !NoDesc) {
    fprintf(stderr, "-0 needs -4: the descriptions alone it holds are -4's\n");
    return (1);
  }
  if (Fault == AC_FAULT_BOOK && Count < 3) {
    fprintf(stderr, "-f 16 needs -n 3 or more: the dealer's next payload folded past its second rotation\n");
    return (1);
  }
  Threshold = MaxByz > 1 ? MaxByz + 1 : 2;      /* T > t and T > 1 */
  if (AC_FAULT_SIGNING(Fault) && N - 1 == Threshold) {
    /* seat 0's own leaf is refused and the legs carry R - 1: at T = R
     * it is under threshold by arithmetic, which is not the arm */
    fprintf(stderr, "-f %d needs R > T (N - 1 > %u): seat 0 assembles from the legs alone\n", Fault, Threshold);
    return (1);
  }
  if (Fault == AC_FAULT_POOLS && (MlsS < 2 || !MaxByz || N - 1 == Threshold)) {
    /* the second value at the slot after the first payload's; seats
     * 0..t-1 dealt its (initial, v) and seat t its sign part, so t >= 1;
     * seats 0..t-1 refuse their own leaf and assemble from the legs */
    fprintf(stderr, "-f 13 needs -s 2 or more, t >= 1 and R > T (N - 1 > %u): its second value's slot, seats 0..t, the legs\n", Threshold);
    return (1);
  }
  if (Censor && Fault) {
    fprintf(stderr, "-C with -f makes seats 0 and N-1 both faulty\n");
    return (1);
  }
  if (OlderStopped && (!Older || !Censor || !CutUnit)) {
    fprintf(stderr, "-I :s needs copies, -C and -U: seat N-1 alone short of a member's sign part, past its abandon under -A below the cut\n");
    return (1);
  }
  if (HoldTo && (!MaxByz || Censor)) {
    fprintf(stderr, "-6 needs t >= 1 and not -C: seats 0..t-1, the seats held, are correct seats\n");
    return (1);
  }
  if (Fault == AC_FAULT_REUSE && (MlsS < 2 || Count < 3 || HoldTo < 2)) {
    /* its slots 0..1 at positions 1..2 in their subsets by the hold, so
     * every correct seat's high water stands at slot 1 when position 3,
     * signed at slot 1, is judged */
    fprintf(stderr, "-f 11 needs -s 2 or more, -n 3 or more and -6 2 or more: the dealer in the subsets of its first two slots\n");
    return (1);
  }
  if (Fault == AC_FAULT_BELOW && (MlsS < 2 || Count < 4 || HoldTo < 3)) {
    /* its slots 0..2 at positions 1..3 in their subsets by the hold, so
     * every correct seat's high water stands at slot 2 when position 4,
     * signed at slot 1, is judged */
    fprintf(stderr, "-f 12 needs -s 2 or more, -n 4 or more and -6 3 or more: the dealer in the subsets of its first three slots\n");
    return (1);
  }
  if (BzSeat && (!Byz || (MaxByz < 2 && !LapseAt))) {
    fprintf(stderr, "-2 needs -b, and t >= 2 for two faulty seats or -o, whose seat N-1 is a correct seat\n");
    return (1);
  }
  if (BzPick && (!BzSeat || BzPick >= N)) {
    fprintf(stderr, "-O b:s needs -2 and s below N-1: the Byzantine seat s in place of N-2\n");
    return (1);
  }
  if (BzPick && (LapseAt || LatePast || NoDesc || DescWait || HoldKept || HoldTo || SplitK)) {
    fprintf(stderr, "-O b:s is alone of -o, -5, -4, -0, -8, -6 and -S, which act on seats of their own below N-2\n");
    return (1);
  }
  BzSeat = BzPick ? BzPick - 1 : BzSeat ? N - 2 : N - 1;
  if ((Byz & 65536) && (BzSeat == N - 1 || (BzPick && BzSeat) || !Cut || !CutPast || Count != 1 || (Byz & (2048 | 32768)))) {
    fprintf(stderr, "-b 65536 needs -2 (with -O b:s, s 0), -x with -7 and -n 1, and neither 2048 nor 32768: seat N-1 at position 1 with no high water, position 2 every seat's noop\n");
    return (1);
  }
  /* -b 65536 with scenes naming a member: its noop of theirs */
  for (i = 0; (Byz & 65536) && i < NScenes && !RelWant; ++i)
    if (Scenes[i].x != AC_SEATS)
      RelWant = Scenes[i].x + 1;
  if (RelWant && (RelWant - 1 == BzSeat || RelWant == N)) {
    fprintf(stderr, "-b 65536's scenes name a member its noop cannot be: neither the Byzantine seat nor N-1\n");
    return (1);
  }
  if (Accomplice && (!Fault || AC_FAULT_SIGNING(Fault) || AC_FAULT_SPENT(Fault) || Fault == AC_FAULT_POOLS || MaxByz < 2 || Byz || Censor)) {
    fprintf(stderr, "-a needs a dealer's fault of -f 1..6 or 9 and t >= 2, and neither -b nor -C: the dealer and its accomplice are the two faulty seats\n");
    return (1);
  }
  if (Refuse && (Refuse >= N || Fault || (Byz && BzSeat == N - 1))) {
    fprintf(stderr, "-O names a member other than seat N-1, 0..N-2, and seat N-1 is a correct seat: neither -f nor -b at it\n");
    return (1);
  }
  if ((QuietLeg || QuietAsk) && ((QuietLeg && QuietAsk) || Fault || Byz || Censor || Accomplice || LapseAt || reboot
                              || LongAt || Refuse || Freeze)) {
    fprintf(stderr, "-O Q takes one form, seat N-1 a correct seat quiet as the one of t: not with -f, -b, -C, -a, -o, -R, -u :k, -O at or -Q\n");
    return (1);
  }
  if (!MemSeatSet)
    MemSeat = N - 1;
  if (MemSeatSet && (!MemOnce || MemMake || MemSeat >= N)) {
    fprintf(stderr, "-O w:s needs -O m, not -O i, and s below n\n");
    return (1);
  }
  /* -C 2's seat 2 runs the correct library, and is no faulty seat to the
   * judge, but the harness cuts its parts to seat N-1, so its memory is
   * refused nowhere: its sends are the scene's, not its own word */
  if ((MemOnce || MemMake) && ((Fault && MemSeat == N - 1) || (Byz && BzSeat == MemSeat)
                             || (Accomplice && MemSeat == N - 2) || (Censor && !MemSeat) || (Censor == 2 && MemSeat == 2))) {
    fprintf(stderr, "-O m refuses its seat's memory, and that seat is a correct seat: not -f's dealer, -b's, -a's or -C's\n");
    return (1);
  }
  if (Byz && (Censor || (Fault && (Byz != 524288 || !AC_FAULT_SLOT0(Fault)
                                    || (BzSeat != N - 1 && (BzSeat != N - 2 || BzPick || MaxByz < 2)))))) {
    fprintf(stderr, "-b with -C makes seats 0 and N-1 both faulty; with -f the dealer's expectations are another arm's,\n"
            "but -b 524288's at the dealer that never rotates, -f 7 or 15, or beside it at N-2 (-2, t >= 2)\n");
    return (1);
  }
  if (Byz && BzSeat == N - 1 && (Idle || Lag || LoseOnce || Cut || CutEgr != ~0u || CutUnit || CutAgr || SplitM || LapseAt || LatePast)) {
    fprintf(stderr, "-b with -i, -z, -x, -X, -U, -q, -S, -o or -5 acts on seat N-1 twice: one arm at a time, or -2\n");
    return (1);
  }
  if ((LapseAt || LatePast) && (2 * (N - 2 - !!Byz) <= N + MaxByz || Threshold != 2)) {
    fprintf(stderr, "-%c: the member needs its echoes without seats 0 and 1, and the Byzantine seat's, and each of the two is given its unit's data parts from two seats, so T = 2: 6 1, with -b 8 1\n",
            LapseAt ? 'o' : '5');
    return (1);
  }
  if (CutAtPos && (CutAtEnd || CutAtPos > Count || Freeze || reboot || CutAgr || (!Cut && !CutUnit && CutEgr == ~0u)
                   || (CutAll && !Cut))) {
    fprintf(stderr, "-y pP needs a cut from its start (-x, -X, -U; -x with -Y, whose judge reads every seat's ingress"
            " dark) and P from 2 to -n, and not -q, -Q or -R: seat N-1's INITIAL of P\n");
    return (1);
  }
  if (CutAtEnd && (Callers < N || CutAll || Freeze || reboot)) {
    fprintf(stderr, "-y e begins seat N-1's cut once its value of the ending link is out: not with -E, where it calls no end, nor -Y, -Q or -R\n");
    return (1);
  }
  if (RefuseEver && (Cut || (CutEgr && CutEgr != ~0u) || CutUnit || Freeze || reboot)) {
    fprintf(stderr, "-O S strands seat N-1 on its own memory: not with -x, -X, -U, -Q or -R, whose seat N-1 is judged otherwise\n");
    return (1);
  }
  if (RingStart && reboot) {
    fprintf(stderr, "-M :start places each seat's first record once: not with -R\n");
    return (1);
  }
  if (reboot && (Callers < N || Freeze || NLinks)) {
    fprintf(stderr, "-R reboots from the end: not with -E, where no end comes, nor -Q or -T, whose marks are one chain's\n");
    return (1);
  }
  if (CutEgr == ~0u)
    CutEgr = Cut;
  /* a reboot deals afresh: the held would outlive their keys.  A cut is
   * the network's too: a held datagram fed while it holds is cut as any
   * arrival is, and its end drains the socket, not what the network holds */
  if (NScenes && reboot) {
    fprintf(stderr, "-O E is alone of -R\n");
    return (1);
  }
  if ((Byz & 524288) && (Byz != 524288 || !AC_FAULT_SLOT0(Fault) || (BzSeat != N - 1 && (BzSeat != N - 2 || BzPick || MaxByz < 2)))) {
    fprintf(stderr, "-b 524288 is alone, with the dealer that never rotates, -f 7 or 15: at it, or beside it at N-2 (-2, t >= 2)\n");
    return (1);
  }
  if (HoldIdle && !HoldKept) {
    fprintf(stderr, "-O H needs -8: the hold it moves\n");
    return (1);
  }
  if (LetGo && (!Cut || CutAll || reboot)) {
    fprintf(stderr, "-O L needs -x, not -Y or -R: seat N-1 cut, carried back by recover legs\n");
    return (1);
  }
  if (FrmM && FrmSeat >= N) {
    fprintf(stderr, "-O F:s: s is a seat, below %u\n", N);
    return (1);
  }
  if (FrmM && HoldKept) {
    fprintf(stderr, "-O F is refused with -8: both hold at the put, and a send dropped under -O F's would pass -8's judge\n");
    return (1);
  }
  for (i = 0; i < NScenes; ++i)
    if (Scenes[i].to >= N || Scenes[i].by >= N || (Scenes[i].from != AC_SEATS && (Scenes[i].from >= N || Scenes[i].from == Scenes[i].to))
     || (Scenes[i].x != AC_SEATS && Scenes[i].x >= N) || (Scenes[i].evM != AC_SEATS && Scenes[i].evM >= N)
     || (*Scenes[i].proof && Scenes[i].pfM != AC_SEATS && Scenes[i].pfM >= N)
     || (*Scenes[i].st && (Scenes[i].stBy >= N || (Scenes[i].stM != AC_SEATS && Scenes[i].stM >= N)))) {
      fprintf(stderr, "-O E's seats and members are below N, its sender not its receiver\n");
      return (1);
    }
  if (HoldKept && (!Cut || CutAll || CutEgr != Cut || CutPast || N <= 4 + MaxByz || !MaxByz || Count < 3 || reboot)) {
    fprintf(stderr, "-8 needs -x, t >= 1, N > 4 + t and -n 3 or more, and not -Y, -X, -7 or -R: seat 2's value echoed without seats 0 and N-1\n");
    return (1);
  }
  if (CutPast && (!Cut || CutAll || CutEgr != Cut || DelayMs || (Older && !OlderRcv))) {
    fprintf(stderr, "-7 needs -x, and not -Y, -X, -L or -I without -h: a row said while its position was live never comes after the cut\n");
    return (1);
  }
  if (PlayBack && (!Pause2Len || !Cut || Byz)) {
    fprintf(stderr, "-O J needs -Z given again and -x, and not -b: the pause it is judged in, the return it waits for\n");
    return (1);
  }
  if (SayFalse && (!Pause2Len || !Cut || Byz || PlayBack || Count > SAID_NAMES)) {
    fprintf(stderr, "-O Y needs -Z given again, -x and -n at most %d, and not -b or -O J: the pause it is judged in, the return it waits for\n", SAID_NAMES);
    return (1);
  }
  if ((Byz & 4194304) && !Pause2Len) {
    fprintf(stderr, "-b 4194304 needs -Z given again, the pause its names are judged in\n");
    return (1);
  }
  if (PauseToPos && PauseToPos > Count) {
    fprintf(stderr, "-Z from:fK needs K at most -n, %u, a position the seats fold\n", Count);
    return (1);
  }
  if (Pause2Len && reboot) {
    fprintf(stderr, "-Z given again is judged on the first chain's return: not with -R\n");
    return (1);
  }
  if (CutRecs && (CutAll || reboot || Freeze)) {
    fprintf(stderr, "-x rK is seat N-1's cut alone, held to the others' records: not with -Y, -Q or -R\n");
    return (1);
  }
  if (CutUnitRec && (CutAll || CutLive || reboot || CutFrom || CutAtPos || CutAtEnd)) {
    fprintf(stderr, "-U r is seat N-1's cut alone from the go, and its end a state: not with -Y, -y, :l or -R\n");
    return (1);
  }
  if (CutLive && (CutPast || CutAll || Freeze || HoldKept || reboot || (!Cut && !CutUnit))) {
    fprintf(stderr, ":l needs -x or -U, and not -7, -Y, -Q, -8 or -R: the cut ends inside the others' live windows\n");
    return (1);
  }
  if (DescHold && (!CutPast || DescHold > 2)) {
    fprintf(stderr, "-1 is 1 or 2, and needs -x and -7: seat N-1 carried by recover legs alone\n");
    return (1);
  }

  for (i = 0; i < AC_SEATS; ++i) {
    pub[i] = 0;
    blob[i] = 0;
    opFd[i] = -1;
    quiet[i] = 0;
  }

  /* The sizes the construction fixes at this membership derive as every
   * seat derives them, the knobs standing where they are set; the
   * harness's own bounds beside: the blob within the message a proposal
   * admits.  -B declares the longest burst it makes, twice its mean. */
  P.lossPct = DropPct;
  /* the path's delay declared, -L's, the most of what is applied at the
   * sendto; the host's answer, what a sizing measured this host adds
   * (-S), applied nowhere */
  P.delayMs = DelayMs;
  P.hostMs = SizeMs;
  P.rowHostMs = SizeRowMs;
  P.burstMs = 2 * BurstLen;
  if ((abandonOwn = !Abandon))
    Abandon = 1u << 30;                 /* the patience first */
  if (acTestDerive(S, &Knobs)) {
    fprintf(stderr, "no seat from these parameters: %s:%s/%s, N=%u t=%u, -s %u, -F %u, -M %lu (a retention below one record, or an abandon below one agreement with a member gone at t > 0, among the reasons)\n",
            Sign->name, Commit->name, Kdf->name, N, MaxByz, MlsS, DgramMax, Retention);
    return (1);
  }
  if (BlobLen > MsgMax) {
    fprintf(stderr, "-u %u: the message a proposal admits at T=%u is %u\n", BlobLen, Threshold, MsgMax);
    return (1);
  }
  /* -T Nt=: each phase N ticks of the run's tick after the go */
  if (LinkTicks)
    for (i = 0; i < NLinks; ++i) {
      if (LinkAt[i] > ~0UL / TickMs) {
        fprintf(stderr, "-T: phase %u's %lut passes what an unsigned long holds in ms at a %u ms tick\n", i, LinkAt[i],
                TickMs);
        return (1);
      }
      LinkAt[i] *= TickMs;
    }
  /* -O c:Nt: the wrap N ticks of the run's tick after the start */
  if (ClockTicks) {
    if (ClockAt > ~0UL / 1000 / TickMs) {
      fprintf(stderr, "-O c:%lut passes what an unsigned long holds in us at a %u ms tick (%lu ticks)\n", ClockAt, TickMs,
              ~0UL / 1000 / TickMs);
      return (1);
    }
    ClockOff = 0UL - ClockT0 - ClockAt * TickMs * 1000UL;
  }
  /* -M k/dr: k/d records of the longest, at least one */
  if (RetainRec) {
    if (RecMax > ~0UL / RetainNum) {
      fprintf(stderr, "-M %lu/%lur: past what an unsigned long holds at a record of %u\n", RetainNum, RetainDen, RecMax);
      return (1);
    }
    Retention = RecMax * RetainNum / RetainDen;
    if (RingEnd > Retention || RingStart >= Retention) {
      fprintf(stderr, "-M %lu/%lur: %lu bytes, %lu/%lu records of %u, and its :start or :ek past it\n", RetainNum, RetainDen,
              Retention, RetainNum, RetainDen, RecMax);
      return (1);
    }
  }
  /* the harness's abandon, where -A does not declare one: twice the
   * least the seat takes, one agreement with a member gone (acDerive),
   * the patience already holding the retries the declared loss makes */
  if (abandonOwn) {
    for (Abandon = Patience + 1; Abandon < (unsigned int)-1 / 2; Abandon += Abandon / 8 + 1)
      if (!acTestDerive(S, &Knobs))
        break;
    while (Abandon > Patience + 1 && (--Abandon, !acTestDerive(S, &Knobs)))
      ;
    if (acTestDerive(S, &Knobs))
      ++Abandon;
    if (Abandon >= (unsigned int)-1 / 2) {
      fprintf(stderr, "-g %u: twice the least abandon the seat takes is past the counts; declare -A\n", Patience);
      return (1);
    }
    Abandon *= 2;
  }
  /* again at the tick and the abandon the seats will derive */
  if (acTestDerive(S, &Knobs)) {
    fprintf(stderr, "no seat at an abandon of %u sweeps at a patience of %u\n", Abandon, Patience);
    return (1);
  }
  /* a guard only, never a judge: 128 ticks a position, a count with no
   * derivation of its own, so a run whose positions stall is capped
   * rather than left running; the end run, the last link's exchange legs
   * to their abandon and then an abandon of leg ticks to the end's shut,
   * a leg's sweep at most ceil(legTick / tick) ticks past its last, twice
   * over; and the wait -o ticks declares, the unit seats 0 and 1 need
   * landing only past it; the longest the count holds */
  if (!TickCap) {
    unsigned long c;
    unsigned long r;

    r = (LegTickMs - 1) / TickMs + 1;
    c = 128UL * (StopAt ? StopAt : QUOTA(N - 1) + 1) + (LapseWord ? 0 : LapseAt);
    if (r > ((unsigned long)-1 - c) / 4 / Abandon)
      c = (unsigned long)-1;
    else
      c += 4UL * Abandon * r;
    TickCap = c > (unsigned int)-1 ? (unsigned int)-1 : c;
  }
  Dead = Cut && !CutAll && Cut >= TickCap && CutEgr >= TickCap;
  /* the self-checks' copies of P derive at other memberships and
   * datagrams, each at its own floor */
  igr = P.igrTable;
  P.igrTable = 0;
  /* the derivation's refusals as ac.h states them, a sample of each
   * kind, one breach on a copy that otherwise derives */
  {
    struct acTest k;
    struct acPar q;
    struct acHash hs;
    struct acHash hk;
    unsigned long pd;
    unsigned int bad;
    unsigned int p0;
    unsigned int n0;
    unsigned int pm;
    int d0;
    int kOk;
    static const unsigned char nf[][2] = { { 31, 4 }, { 25, 5 }, { 21, 6 } };

    q = P;
    bad = !!acTestDerive(&q, &Knobs);
    q = P;
    q.self = N;
    bad |= !acTestDerive(&q, &Knobs) << 1;
    /* the sign role, then the commit role: a width not 1 << h, an h
     * past the width's bits, no final */
    q = P;
    hs = *P.sign;
    hs.size = 1U << (hs.h - 1);
    q.sign = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 2;
    hs = *P.sign;
    hs.h = 8 * sizeof (hs.size);
    q.sign = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 3;
    hs = *P.sign;
    hs.final = 0;
    q.sign = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 4;
    q = P;
    hs = *P.commit;
    hs.size = 1U << (hs.h - 1);
    q.commit = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 2;
    hs = *P.commit;
    hs.h = 8 * sizeof (hs.size);
    q.commit = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 3;
    hs = *P.commit;
    hs.final = 0;
    q.commit = &hs;
    bad |= !acTestDerive(&q, &Knobs) << 4;
    q = P;
    hk = *P.kdf;
    hk.size = 0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 5;
    hk = *P.kdf;
    hk.hkdf = 0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 6;
    /* a kdf role without its keyed HMAC's size, keying or run, a keyed
     * state of no bytes, and one whose n copies pass the count */
    hk = *P.kdf;
    hk.ktsize = 0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 25;
    hk = *P.kdf;
    hk.kinit = 0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 26;
    hk = *P.kdf;
    hk.khmac = 0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 27;
    hk = *P.kdf;
    hk.ktsize = ktsize0;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 28;
    hk = *P.kdf;
    hk.ktsize = ktsizeMax;
    q.kdf = &hk;
    bad |= !acTestDerive(&q, &Knobs) << 29;
    /* the counts past an unsigned int: a patience no abandon passes; at
     * t > 0 an abandon under the floor where a patience's product wraps; a
     * burst's patience at a tick of 1 ms; a burst's patience at the
     * derived tick, or the run's where the run sets one the derived
     * refuses, in full, its ceiling over the patience with no burst; a
     * host's answer whose round trip wraps, a path's delay whose least
     * multiple, a leg's five crossings, does, and at 3 bits/s the longest
     * train's datagrams (8 2 at 80% loss) and the unit's (100 33 at 45%,
     * where the sign part's datagrams to the others pass the tick first)
     * past what the tick holds, and at a set pacing of 1250 s a
     * datagram, which holds those, the value's rows (8 2 at 94%), and
     * the exchange legs' trains (8 2 at 80%) under a set tick of 50,
     * since a derived tick at its longest holds the leg tick there
     * whatever the leg's own guards do; and where the tick is its
     * longest the parity's wait is the step it could not hold, so the
     * sign part has parity (100 33 at 70%, none at the longest tick's
     * own wait); each the tick the longest it holds where the seat's
     * clock holds that, refused where it does not (each the guard it
     * reaches by its mutant); a pacing of LONG_MAX, past the framer's
     * four bytes where a long is 64 bits, its train past the framer's
     * quarter where it is 32 */
    k = Knobs;
    k.patience = (unsigned int)-1;
    q = P;
    q.abandon = (unsigned int)-1;
    bad |= !acTestDerive(&q, &k) << 7;
    if (P.t) {
      k.patience = 0x30000000;
      q = P;
      q.abandon = 0x50000001;
      bad |= !acTestDerive(&q, &k) << 8;
    }
    k = Knobs;
    k.patience = 0;
    k.tickMs = 1;
    q = P;
    q.burstMs = (unsigned int)-1;
    q.abandon = (unsigned int)-1;
    bad |= !acTestDerive(&q, &k) << 9;
    k.tickMs = k.legTickMs = 0;
    q = P;
    q.burstMs = 0;
    q.abandon = (unsigned int)-1;
    if ((d0 = acTestDerive(&q, &k)) && Knobs.tickMs) {
      k.tickMs = Knobs.tickMs;
      q = P;
      q.burstMs = 0;
      q.abandon = (unsigned int)-1;
      d0 = acTestDerive(&q, &k);
    }
    p0 = q.patience;
    q = P;
    q.burstMs = (unsigned int)-1;
    q.abandon = (unsigned int)-1;
    /* where a long is no wider than an int the abandon's floor at that
     * burst is past one, its waits counted on the base tick: refused, and
     * a sixteenth of it, its nine or so bursts inside one, is not */
    if ((unsigned long)-1 == (unsigned int)-1) {
      bad |= !acTestDerive(&q, &k) << 10;
      q = P;
      q.burstMs = (unsigned int)-1 / 16;
      q.abandon = (unsigned int)-1;
    }
    bad |= (d0 || acTestDerive(&q, &k) || q.patience != p0 + (q.burstMs - 1) / q.tickMs + 1) << 10;
    for (n0 = 0; n0 < 2; ++n0) {
      k = Knobs;
      k.tickMs = k.legTickMs = 0;
      q = P;
      q.abandon = (unsigned int)-1;
      q.hostMs = n0 ? 0 : 0x80000000;
      q.delayMs = n0 ? 0x40000000 : 0;
      if ((unsigned long)-1 / 2 / 1000 >= (unsigned int)-1)
        bad |= (acTestDerive(&q, &k) || q.tickMs != (unsigned int)-1 || q.legTickMs != (unsigned int)-1) << 11;
      else
        bad |= !acTestDerive(&q, &k) << 11;
    }
    /* each one-way crossing of a value's broadcast, from this seat's
     * launch to the last ACCEPTED, charges the tick the path's delay: a
     * seat's launch on another's row one, and the broadcast's four; a
     * leg's five the leg tick, its own four and its
     * initiator's SUBSET a crossing after this seat's, under a set tick
     * of 50 so it is not raised to the tick; the host's answer twice
     * each.  At no loss: under one, a longer wait to send again gives
     * the trains more parity (acParity), and the tick their wire time.
     * Where the run's physics refuses these delays or saturates a tick
     * the line says the check was not made */
    {
      unsigned int tk[3];
      unsigned int lg[3];

      for (kOk = 1, n0 = 0; n0 < 6; ++n0) {
        k = Knobs;
        k.tickMs = n0 < 3 ? 0 : 50;
        k.legTickMs = 0;
        q = P;
        q.lossPct = 0;
        q.delayMs = n0 % 3 == 1 ? 2000 : 1000;
        q.hostMs = n0 % 3 == 2 ? 1000 : 0;
        q.abandon = (unsigned int)-1;
        if (acTestDerive(&q, &k) || q.tickMs == (unsigned int)-1 || q.legTickMs == (unsigned int)-1)
          kOk = 0;
        else if (n0 < 3)
          tk[n0] = q.tickMs;
        else
          lg[n0 - 3] = q.legTickMs;
      }
      if (kOk)
        bad |= (tk[1] - tk[0] != 5000U || tk[2] - tk[0] != 2000
             || lg[1] - lg[0] != 5000 || lg[2] - lg[0] != 2000) << 11;
    }
    k = Knobs;
    k.tickMs = k.legTickMs = 0;
    k.patience = 0;
    k.rounds = 0;
    for (n0 = 0; n0 < 5; ++n0) {
      k.shardDelayUs = n0 == 1 ? 1250000000 : -1;
      k.tickMs = n0 == 3 ? 50 : 0;
      q = P;
      q.commit = q.sign = &Suites[0];
      q.kdf = &Suites[1];
      q.n = n0 == 2 || n0 == 4 ? 100 : 8;
      q.t = n0 == 2 || n0 == 4 ? 33 : 2;
      q.self = 0;
      q.bwLimit = 3;
      q.lossPct = n0 == 4 ? 70 : n0 == 2 ? 45 : n0 == 1 ? 94 : 80;
      q.delayMs = 0;
      q.hostMs = 0;
      q.burstMs = 0;
      q.retention = (unsigned long)-1;
      q.dgramMax = 0;
      q.mlsS = 0;
      q.abandon = (unsigned int)-1;
      if ((unsigned long)-1 / 2 / 1000 >= (unsigned int)-1)
        bad |= (acTestDerive(&q, &k) || q.tickMs != (n0 == 3 ? 50 : (unsigned int)-1)
             || q.legTickMs != (unsigned int)-1
             || (n0 == 4 && (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_SIGN), q.unitFixed,
                                        &pm, &pd) || !pm))) << 11;
      else
        bad |= !acTestDerive(&q, &k) << 11;
    }
    k.shardDelayUs = -1;
    k.tickMs = 0;
    /* and the exchange legs' wait alone the step it could not hold: 100
     * 33 at 20% and 1000 bits/s, the tick within its field and the leg
     * tick its longest, the legs' sign part more parity than under a
     * leg tick set at that longest, whose wait is the longest itself */
    q = P;
    q.commit = q.sign = &Suites[0];
    q.kdf = &Suites[1];
    q.n = 100;
    q.t = 33;
    q.self = 0;
    q.bwLimit = 1000;
    q.lossPct = 20;
    q.delayMs = 0;
    q.hostMs = 0;
    q.burstMs = 0;
    q.retention = (unsigned long)-1;
    q.dgramMax = 0;
    q.mlsS = 0;
    q.abandon = (unsigned int)-1;
    if ((unsigned long)-1 / 2 / 1000 < (unsigned int)-1)
      bad |= !acTestDerive(&q, &k) << 11;
    else if (acTestDerive(&q, &k) || q.tickMs == (unsigned int)-1 || q.legTickMs != (unsigned int)-1
          || acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_BESIDE, AC_PART_SIGN), q.unitFixed, &pm, &pd))
      bad |= 1U << 11;
    else {
      k.legTickMs = (unsigned int)-1;
      if (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_BESIDE, AC_PART_SIGN), q.unitFixed, &p0, &pd)
       || p0 >= pm)
        bad |= 1U << 11;
      k.legTickMs = 0;
    }
    /* bit 31: the longest part is the framer's longest message at its
     * parity, its k data shards and their parity within the 256 shards
     * rsec takes, and a loss whose longest message holds no sign part
     * refused: 4 1 at 508 bytes, a datagram both widths take, 92% (eleven
     * shards and 214 parity on the value broadcast's column, 5227 bytes)
     * and 93% (under the sign part's ten shards, 4292 bytes) */
    q = P;
    q.commit = q.sign = &Suites[0];
    q.kdf = &Suites[1];
    q.n = 4;
    q.t = 1;
    q.self = 0;
    q.bwLimit = 2500000;
    q.lossPct = 92;
    q.delayMs = 0;
    q.hostMs = 0;
    q.burstMs = 0;
    q.retention = 0;
    q.dgramMax = 508;
    q.mlsS = 0;
    q.abandon = (unsigned int)-1;
    if (acTestDerive(&q, &k))
      bad |= 0x80000000U;
    else {
      unsigned int pk;
      unsigned int pn;
      unsigned int fits;

      /* on every column a data part rides, the value broadcast's, the
       * exchange's and the recovery's, k + m under 256 and no less than
       * a shard fewer's, and one shard more fitting on none of them
       * (acParity) */
      pk = (q.partMax + q.hmacSz) / q.shard;
      fits = 0;
      for (n0 = 0; n0 < 3; ++n0) {
        if (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST + n0, AC_KIND_BESIDE, AC_PART_DATA), q.partMax, &pm,
                       &pd)
         || acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST + n0, AC_KIND_BESIDE, AC_PART_DATA), q.partMax + q.shard,
                       &pn, &pd)
         || pk + pm > 255)
          bad |= 0x80000000U;
        fits += pk + 1 + pn < 256 && pn >= pm;
      }
      if (q.partMax != q.shardMax || (q.partMax + q.hmacSz) % q.shard || fits == 3)
        bad |= 0x80000000U;
    }
    q.lossPct = 93;
    if (!acTestDerive(&q, &k))
      bad |= 0x80000000U;
    /* bit 23: the words a row carries for its sender alone and a part's
     * gate (acParity), at 508 bytes and 2500000 bits/s with no delay: at
     * 3 0 and 5%, a READY's that its sender has accepted, so the
     * agreement's READY has parity where its count needs no other
     * seat's, and an ECHO's to its initiator that it holds the INITIAL
     * and its part, so a value broadcast's ECHO has more than an
     * agreement's, whose INITIAL has no part beside it; at 20%, a part
     * gates its recipient's ECHO, E - 1 of the others, so at 7 2, E - 1
     * all four others and T three, a part of four data shards has no
     * less than at 4 1, where both are its two others */
    q = P;
    q.commit = q.sign = &Suites[0];
    q.kdf = &Suites[1];
    q.n = 3;
    q.t = 0;
    q.self = 0;
    q.bwLimit = 2500000;
    q.lossPct = 5;
    q.delayMs = 0;
    q.hostMs = 0;
    q.burstMs = 0;
    q.retention = (unsigned long)-1;
    q.dgramMax = 508;
    q.mlsS = 0;
    q.abandon = (unsigned int)-1;
    if (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_READY, 0), 1, &pm, &pd) || !pm
     || acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_ECHO, 0), 1, &pm, &pd)
     || acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_ECHO, 0), 1, &p0, &pd) || p0 <= pm)
      bad |= 1U << 23;
    q.n = 7;
    q.t = 2;
    q.lossPct = 20;
    if (acTestDerive(&q, &k))
      bad |= 1U << 23;
    else if (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_DATA), 4 * q.shard - q.hmacSz, &pm,
                        &pd))
      bad |= 1U << 23;
    else {
      q.n = 4;
      q.t = 1;
      if (acTestPace(&q, &k, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_DATA), 4 * q.shard - q.hmacSz, &p0,
                     &pd) || p0 > pm)
        bad |= 1U << 23;
    }
    /* and the longest message a proposal admits, in full: as bytes
     * nothing compresses (every byte value alike), its stream fills the
     * T shards the ciphertext is, and one byte more passes them */
    q = P;
    if (acTestDerive(&q, &Knobs))
      bad |= 0x80000000U;
    else {
      unsigned char *hb;
      unsigned char ho;
      unsigned int j;

      if (!(hb = malloc(q.msgMax + 1))) {
        fprintf(stderr, "no memory for the longest message\n");
        return (1);
      }
      for (j = 0; j <= q.msgMax; ++j)
        hb[j] = j & 0xff;
      if (hufEncode(&ho, 0, hb, q.msgMax) > q.shardMax * q.T
       || hufEncode(&ho, 0, hb, q.msgMax + 1) <= q.shardMax * q.T)
        bad |= 0x80000000U;
      free(hb);
    }
    k = Knobs;
    k.tickMs = k.legTickMs = 0;
    k.shardDelayUs = LONG_MAX;
    q = P;
    bad |= !acTestDerive(&q, &k) << 12;
    /* where a long holds a full datagram's bits, the framer's four
     * bytes of pace: 1260 wire bytes at 2 bits/s is 5.04e9 us, at 3
     * bits/s 3.36e9; where it does not, pace's bits: 537 wire bytes x
     * 8e6 is past 2^32 - 1, 536 not; the longest message's train at
     * the last pacing the framer's quarter of a long holds, and one
     * past; at 4/64, 5/64 and 6/64 of that pacing, the tick, the train
     * to every other seat among it, with the longest train past half
     * the seat's clock at 31, 25 and 21 seats, each the least seats
     * refused at its pacing, rmd128 signing and rmd160 the kdf at no
     * loss and no delay; sha256 at 12 seats and 6700 bits/s, the
     * tick with the longest train past half the clock where each alone
     * is not.  Each with the leg tick set at its tick, the least derive
     * takes, so the tick's bound decides: derived, the legs' (N - 1)
     * (N - 2) trains pass half the clock at far fewer seats */
    k = Knobs;
    k.shardDelayUs = -1;
    q = P;
    q.abandon = (unsigned int)-1;  /* the pacing alone decides */
    if ((unsigned long)-1 / 1260 >= 8000000) {
      /* the datagram's records the default retention's, past the run's
       * -M, which a smaller datagram's records may fit alone */
      q.dgramMax = 0;
      q.retention = 0;
      q.bwLimit = 2;
      bad |= !acTestDerive(&q, &k) << 13;
      q = P;
      q.abandon = (unsigned int)-1;
      q.dgramMax = 0;
      q.retention = 0;
      q.bwLimit = 3;
      bad |= !!acTestDerive(&q, &k) << 14;
    } else {
      q.dgramMax = 509;
      bad |= !acTestDerive(&q, &k) << 17;
      q = P;
      q.abandon = (unsigned int)-1;
      q.dgramMax = 508;
      bad |= !!acTestDerive(&q, &k) << 18;
      k = Knobs;
      k.tickMs = k.legTickMs = 1000;
      k.shardDelayUs = -1;
      q = P;
      q.abandon = (unsigned int)-1;
      q.dgramMax = 508;
      q.lossPct = 0;
      q.retention = 0;
      d0 = acTestDerive(&q, &k);
      k.shardDelayUs = (unsigned long)-1 / 4 / ((q.partMax + q.hmacSz + q.shard - 1) / q.shard);
      q = P;
      q.abandon = (unsigned int)-1;
      q.dgramMax = 508;
      q.lossPct = 0;
      q.retention = 0;
      bad |= (d0 || acTestDerive(&q, &k)) << 20;
      ++k.shardDelayUs;
      q = P;
      q.abandon = (unsigned int)-1;
      q.dgramMax = 508;
      q.lossPct = 0;
      q.retention = 0;
      bad |= !acTestDerive(&q, &k) << 21;
      for (n0 = 0; n0 < 2 * sizeof (nf) / sizeof (nf[0]); ++n0) {
        k.tickMs = k.legTickMs = 0;
        k.shardDelayUs = -1;
        q = P;
        q.commit = q.sign = &Suites[0];
        q.kdf = &Suites[1];
        q.n = nf[n0 / 2][0];
        q.t = 4;
        q.self = 0;
        q.lossPct = 0;
        q.delayMs = 0;
        q.hostMs = 0;
        q.burstMs = 0;
        q.retention = 0;
        q.dgramMax = 508;
        q.mlsS = 0;
        q.abandon = (unsigned int)-1;
        d0 = acTestDerive(&q, &k);
        k.shardDelayUs = (unsigned long)-1 / 4 / ((q.partMax + q.hmacSz + q.shard - 1) / q.shard) / 64 * nf[n0 / 2][1];
        q = P;
        q.commit = q.sign = &Suites[0];
        q.kdf = &Suites[1];
        q.n = nf[n0 / 2][0] - n0 % 2;
        q.t = 4;
        q.self = 0;
        q.lossPct = 0;
        q.delayMs = 0;
        q.hostMs = 0;
        q.burstMs = 0;
        q.retention = 0;
        q.dgramMax = 508;
        q.mlsS = 0;
        q.abandon = (unsigned int)-1;
        acTestDerive(&q, &k);
        k.legTickMs = q.tickMs;
        bad |= (d0 || (acTestDerive(&q, &k) != 0) == n0 % 2) << 19;
      }
      k = Knobs;
      k.tickMs = k.legTickMs = 0;
      k.shardDelayUs = -1;
      q = P;
      q.commit = q.sign = q.kdf = &Suites[2];
      q.n = 12;
      q.t = 1;
      q.self = 0;
      q.dgramMax = 508;
      q.bwLimit = 6700;
      q.lossPct = 0;
      q.delayMs = 0;
      q.hostMs = 0;
      q.burstMs = 0;
      q.retention = 0;
      q.abandon = (unsigned int)-1;
      acTestDerive(&q, &k);
      k.legTickMs = q.tickMs;
      bad |= !acTestDerive(&q, &k) << 24;
    }
    /* a description longer than the sign part: the 8-byte suite at
     * 256 seats, held by the longest message at no loss, and refused
     * where that message holds the sign part and not the description:
     * 30 bytes, 256 shards of 7 less the proof, 1772 bytes, between a
     * sign part of 1244 and a description of 2080 (with no loss no
     * parity, so the longest message is every shard the code takes);
     * the first with the leg tick set at its tick, whose 255 x 254 trains
     * pass half the clock where a long is 32 bits, the second with both
     * ticks set, so the description alone refuses it */
    k = Knobs;
    q = P;
    q.commit = q.sign = &Sign8;
    q.n = 256;
    q.t = 85;
    q.self = 0;
    q.lossPct = 0;
    q.retention = (unsigned long)-1;
    q.abandon = (unsigned int)-1;
    acTestDerive(&q, &k);
    k.legTickMs = q.tickMs;
    bad |= (acTestDerive(&q, &k) || q.partMax < BITS(256) + 256 * Sign8.size) << 22;
    q = P;
    q.commit = q.sign = &Sign8;
    q.n = 256;
    q.t = 85;
    q.self = 0;
    q.lossPct = 0;
    q.dgramMax = 30;
    q.retention = (unsigned long)-1;
    q.abandon = (unsigned int)-1;
    k.tickMs = k.legTickMs = 1000;
    bad |= !acTestDerive(&q, &k) << 22;
    /* the 2-byte commit role beside sha3-512's 64 at four seats, where
     * the rotation's sign part carrying the end is the longest: derived */
    k = Knobs;
    q = P;
    q.commit = &Commit2;
    q.sign = &Suites[4];
    q.n = 4;
    q.t = 1;
    q.self = 0;
    q.lossPct = 0;
    q.dgramMax = 508;
    q.retention = (unsigned long)-1;
    q.abandon = (unsigned int)-1;
    bad |= (acTestDerive(&q, &k) || q.unitFixed + 3 != q.signSz + q.sigLen + 1) << 22;
    if (LONG_MAX / 65536 > 65535) {
      k = Knobs;
      k.tickMs = k.legTickMs = 0;
      k.shardDelayUs = 65535;
      k.shardDelayUs = k.shardDelayUs * 65536 + 65535;
      q = P;
      q.abandon = (unsigned int)-1;
      bad |= !!acTestDerive(&q, &k) << 15;
      ++k.shardDelayUs;
      q = P;
      q.abandon = (unsigned int)-1;
      bad |= !acTestDerive(&q, &k) << 16;
    }
    /* a pacing set at 0, which gives a send no wire time, and at 1 */
    k = Knobs;
    k.tickMs = k.legTickMs = 0;
    k.shardDelayUs = 0;
    q = P;
    bad |= !acTestDerive(&q, &k) << 30;
    /* past what a burst is at so short a tick, in the patience the
     * abandon covers */
    k.shardDelayUs = 1;
    q = P;
    q.abandon = (unsigned int)-1;
    bad |= !!acTestDerive(&q, &k) << 30;
    printf("parameters refused: a self past n - 1, a sign or commit width not 1 << h, an h past the width's, a sign or commit role without final, a kdf of no width, a kdf role without hkdf, ktsize, kinit or khmac, a keyed state of no bytes or past the count, ");
    printf("a patience past the counts, a pacing set at 0, a pacing past the framer's four bytes, derived or "
           "set, and where a long is 32 bits a datagram past 508 bytes, a tick past half the clock, a train past "
           "the framer's quarter, a train with the talk past half the clock; a description in the parts; the "
           "longest sign part a rotation's; the words a row carries for its sender alone and a part's gate; a burst's patience and a delay's tick in "
           "full: %s%s\n",
           bad ? "FAIL" : "ok", kOk ? "" : " (a delay's tick not checked: this run's physics refuses the delays or"
           " saturates the tick)");
    if (bad) {
      fprintf(stderr, "the derivation's refusals: 0x%x\n", bad);
      return (1);
    }
  }
  /* the base tick and a round's patience as ac.h states
   * them, at 4 1, 508 bytes, 2500000 bits/s and an answer of 100 ms */
  {
    struct acTest k;
    struct acPar q;
    struct acPar a;
    unsigned int bad;
    unsigned int d;

    k = Knobs;
    k.tickMs = k.legTickMs = k.baseTickMs = 0;
    k.patience = 0;
    k.shardDelayUs = -1;
    q = P;
    q.commit = q.sign = &Suites[0];
    q.kdf = &Suites[1];
    q.n = 4;
    q.t = 1;
    q.self = 0;
    q.bwLimit = 2500000;
    q.lossPct = 0;
    q.delayMs = 0;
    q.hostMs = 100;
    q.rowHostMs = 0;
    q.burstMs = 0;
    q.retention = (unsigned long)-1;
    q.dgramMax = 508;
    q.mlsS = 0;
    q.abandon = 1U << 20;
    a = q;
    bad = acTestDerive(&a, &k) || a.baseTickMs >= a.tickMs || a.baseTickMs <= 200 || a.rowPatience != a.patience + 1;
    /* 0 is hostMs, and hostMs its own figure alone */
    q.rowHostMs = 100;
    bad |= (acTestDerive(&q, &k) || q.baseTickMs != a.baseTickMs) << 1;
    /* a row's answer moves the base tick by twice itself and nothing else */
    q.rowHostMs = 40;
    bad |= (acTestDerive(&q, &k) || q.baseTickMs != a.baseTickMs - 120 || q.tickMs != a.tickMs
         || q.legTickMs != a.legTickMs || q.patience != a.patience || q.rowPatience != a.rowPatience
         || q.msgMax != a.msgMax || q.recMax != a.recMax) << 2;
    /* one past the tick leaves it the tick, as it is where none fits */
    q.rowHostMs = (unsigned int)-1;
    bad |= (acTestDerive(&q, &k) || q.baseTickMs != q.tickMs || q.tickMs != a.tickMs) << 3;
    /* the path's delay is in it at a leg's five crossings */
    q = a;
    q.delayMs = 10;
    bad |= (acTestDerive(&q, &k) || q.baseTickMs != a.baseTickMs + 50) << 4;
    /* a burst: a round's sweeps at the base tick last it out, and no
     * longer than step 2's at the tick */
    for (d = 1; d <= 20000; d = d * 3 + 1) {
      q = a;
      q.rowHostMs = 40;
      q.burstMs = d;
      if (acTestDerive(&q, &k) || q.rowPatience - a.rowPatience != (d - 1) / q.baseTickMs + 1)
        bad |= 1 << 5;
    }
    /* a tick at its own floor, where the rows' send comes to nothing, a
     * burst with it: the floor, and a patience from no division by 0 */
    for (d = 0; d <= 500; d += 500) {
      q = a;
      q.bwLimit = 1000000000;
      q.hostMs = 0;
      q.burstMs = d;
      bad |= (acTestDerive(&q, &k) || q.tickMs != 50 || q.baseTickMs != 50 || q.rowPatience != q.patience + 1) << 6;
    }
    printf("the base tick: a row's answer 0 the host's, twice itself in it and in no other wait, the tick at"
           " the most, five crossings of the path; a round's patience of a burst: %s\n", bad ? "FAIL" : "ok");
    if (bad) {
      fprintf(stderr, "the base tick: 0x%x\n", bad);
      return (1);
    }
  }
  /* the deployment's entry, as ac.h states it: acDerive the knobs'
   * derivation with none set, and refusing no parameters; acInit
   * refusing no parameters, parameters derive refuses, no callbacks, or
   * one required missing, and
   * a seat it makes running by the parameters derived, which acPar
   * gives, and nothing for no seat; and every call's refusals on a seat
   * not gone, or none, acAvailable's and acParity's too, and acParity's
   * every answer within 256 shards beside k and none with no loss, and
   * at each table cell acParity reaches where its shards hold the HMAC,
   * the m pace takes; no callback but random is
   * called before the go; mlsS 0 for 2, and a retention below one record
   * refused; each of acDerive's refusals of the configuration and the
   * suites, and a rounds past the byte, refused */
  {
    struct acTest zk;
    struct acPar q;
    struct acPar qk;
    struct acCb cb;
    struct ac *a;
    const struct acPar *ap;
    unsigned int bad;
    int dr;

    memset(&zk, 0, sizeof (zk));
    zk.shardDelayUs = -1;
    q = qk = P;
    dr = acDerive(&q);
    bad = dr != acTestDerive(&qk, &zk);
    bad |= (!dr && (q.T != qk.T || q.msgMax != qk.msgMax || q.tickMs != qk.tickMs
                 || q.legTickMs != qk.legTickMs || q.legTickMs < q.tickMs
                 || q.patience != qk.patience || q.rounds != qk.rounds)) << 1;
    /* the tick pinned, the legs derived from the physics as without
     * it, a tick at the least; the legs pinned, as pinned, taken at the
     * tick and refused below it.  A tick pinned at 1 is also every
     * class's parity's wait, so the parity can move the longest message
     * and with it the legs' train: the legs as without it where the
     * longest message is, else derived at the tick or past it.  The
     * patience pinned beside them, which a tick of 1 under -B would
     * otherwise stretch past the abandon, and the abandon past any floor
     * the pinned tick sets */
    if (!dr) {
      zk.patience = q.patience;
      zk.tickMs = q.tickMs;
      qk = P;
      qk.abandon = (unsigned int)-1;
      bad |= (acTestDerive(&qk, &zk) || qk.tickMs != q.tickMs || qk.legTickMs != q.legTickMs) << 1;
      zk.tickMs = 1;
      qk = P;
      qk.abandon = (unsigned int)-1;
      bad |= (acTestDerive(&qk, &zk) || qk.tickMs != 1 || qk.legTickMs < qk.tickMs
           || (qk.msgMax == q.msgMax
            && (q.legTickMs > q.tickMs ? qk.legTickMs != q.legTickMs : qk.legTickMs > q.legTickMs))) << 1;
      zk.legTickMs = q.legTickMs - 1;
      qk = P;
      qk.abandon = (unsigned int)-1;
      bad |= (acTestDerive(&qk, &zk) || qk.legTickMs != q.legTickMs - 1) << 1;
      zk.tickMs = q.tickMs;
      zk.legTickMs = q.tickMs;
      qk = P;
      qk.abandon = (unsigned int)-1;
      bad |= (acTestDerive(&qk, &zk) || qk.legTickMs != q.tickMs) << 1;
      zk.legTickMs = q.tickMs - 1;
      qk = P;
      qk.abandon = (unsigned int)-1;
      bad |= !acTestDerive(&qk, &zk) << 1;  /* the legs set below the tick */
      zk.tickMs = zk.legTickMs = zk.patience = 0;
    }
    bad |= (acDerive(0) != -1) << 2;
    memset(&cb, 0, sizeof (cb));
    cb.chain = hChain;
    cb.message = hMessage;
    cb.released = hReleased;
    cb.send = hSend;
    cb.random = hRandom;
    bad |= !!(a = acInit(&P, &cb)) << 3;
    acFree(a);
    cb.propose = hPropose;
    cb.chain = 0;
    bad |= !!(a = acInit(&P, &cb)) << 9;
    acFree(a);
    cb.chain = hChain;
    cb.message = 0;
    bad |= !!(a = acInit(&P, &cb)) << 10;
    acFree(a);
    cb.message = hMessage;
    cb.released = 0;
    bad |= !!(a = acInit(&P, &cb)) << 11;
    acFree(a);
    cb.released = hReleased;
    cb.send = 0;
    bad |= !!(a = acInit(&P, &cb)) << 12;
    acFree(a);
    cb.send = hSend;
    cb.random = 0;
    bad |= !!(a = acInit(&P, &cb)) << 13;
    acFree(a);
    cb.random = hRandom;
    bad |= !!(a = acInit(0, &cb)) << 4;
    acFree(a);
    bad |= !!(a = acInit(&P, 0)) << 5;
    acFree(a);
    if (!dr) {
      if (!(a = acInit(&P, &cb)) || !(ap = acPar(a)) || ap->n != N || ap->T != q.T || ap->msgMax != q.msgMax
       || ap->tickMs != q.tickMs || ap->legTickMs != q.legTickMs || ap->patience != q.patience)
        bad |= 1 << 6;
      else {
        unsigned char z[AC_PSK + AC_HASH_MAX];
        struct acCounters zc;
        struct acSeatCounters zs;

        /* a seat made and not gone: each call refusing what ac.h says
         * it refuses, and none of them a go */
        memset(z, 0, sizeof (z));
        bad |= (acDeal(0, (P.self + 1) % N, z, z + AC_PSK) != -1 || acDeal(a, (P.self + 1) % N, 0, z) != -1
             || acDeal(a, P.self, z, z + AC_PSK) != -1 || (N < 256 && acDeal(a, N, z, z + AC_PSK) != -1)
             || acDeal(a, (P.self + 1) % N, z, 0) != -1
             || acDeal(a, (P.self + 1) % N, z, z + AC_PSK) || acDeal(a, (P.self + 1) % N, z, z + AC_PSK) != -1) << 14;
        bad |= (acGo(0, z, 0) != -1 || acGo(a, 0, 0) != -1 || acGo(a, z, 0) != -1) << 15;
        bad |= (acInput(0, z, 1, 0) != -1 || acInput(a, 0, 1, 0) != -1 || acInput(a, z, 1, 0) != -1) << 16;
        bad |= (acWork(0, 0) != -1 || acWork(a, 0) != -1) << 17;
        bad |= (acSeatCounters(0, 0, &zs) != -1 || acSeatCounters(a, P.self, &zs) != -1
             || acSeatCounters(a, (P.self + 1) % N, 0) != -1 || acTicks(0)
             || (N < 256 && acSeatCounters(a, N, &zs) != -1)) << 18;
        acCounters(0, &zc);
        acCounters(a, 0);
        acTestCounters(0, 0, 0);
        acEnd(0);
        acQuiet(0);
        /* a null seat's proposal refused; before the go 1, nothing
         * done; a quiet seat's refused */
        bad |= (acAvailable(0) != -1 || acAvailable(a) != 1) << 24;
        acQuiet(a);
        bad |= (acAvailable(a) != -1) << 24;
        /* the parity: a null seat, a class or kind past its two bits, a
         * k outside 1..256 refused; the rest a count of shards within
         * 256 beside k, none with no loss, and at each table cell
         * it reaches (every class and kind at one shard, the parts'
         * columns at every k, where k shards hold the HMAC) the m pace
         * takes for that tag byte and k from a derive of the seat's own
         * parameters */
        {
          unsigned long pd;
          unsigned int pc;
          unsigned int pn;
          unsigned int pk;
          unsigned int pp;
          unsigned int pu;
          int pm;

          bad |= (acParity(0, AC_CLS_ACS, AC_KIND_INITIAL, 1) != -1 || acParity(a, 4, AC_KIND_INITIAL, 1) != -1
               || acParity(a, AC_CLS_ACS, 4, 1) != -1 || acParity(a, AC_CLS_ACS, AC_KIND_INITIAL, 0) != -1
               || acParity(a, AC_CLS_ACS, AC_KIND_INITIAL, 257) != -1) << 26;
          for (pc = 0; pc < 4; ++pc)
            for (pn = 0; pn < 4; ++pn)
              for (pk = 1; pk <= 256; ++pk) {
                if ((pm = acParity(a, pc, pn, pk)) < 0) {
                  bad |= 1U << 26;
                  continue;
                }
                pu = pm;
                if (pk + pu > 256 || (!P.lossPct && pu))
                  bad |= 1U << 26;
                if ((pk == 1 || (pn == AC_KIND_BESIDE && pc != AC_CLS_ACS)) && pk * ap->shard >= ap->hmacSz
                 && (acTestPace(ap, &zk, AC_TAG_BYTE(pc, pn, 0), pk * ap->shard - ap->hmacSz, &pp, &pd) || pp != pu))
                  bad |= 1U << 26;
              }
        }
      }
      acFree(a);
    }
    acFree(0);
    bad |= !!acPar(0) << 7;
    bad |= !!acPub(0) << 19;
    q = P;
    q.self = N;
    bad |= !!(a = acInit(&q, &cb)) << 8;
    acFree(a);
    /* the test entry's refusals, as acInit's: no parameters, callbacks
     * or knobs, each required callback missing, parameters its derive
     * refuses; and its derive of no parameters or no knobs */
    {
      struct acCb cz;
      unsigned int r;

      bad |= (acTestDerive(0, &zk) != -1 || acTestDerive(&q, 0) != -1) << 8;
      bad |= !!(a = acTestInit(0, &cb, &zk)) << 8;
      acFree(a);
      bad |= !!(a = acTestInit(&P, 0, &zk)) << 8;
      acFree(a);
      bad |= !!(a = acTestInit(&P, &cb, 0)) << 8;
      acFree(a);
      bad |= !!(a = acTestInit(&q, &cb, &zk)) << 8;
      acFree(a);
      for (r = 0; r < 6; ++r) {
        cz = cb;
        switch (r) {
        case 0:
          cz.chain = 0;
          break;
        case 1:
          cz.message = 0;
          break;
        case 2:
          cz.released = 0;
          break;
        case 3:
          cz.send = 0;
          break;
        case 4:
          cz.random = 0;
          break;
        default:
          cz.propose = 0;
          break;
        }
        bad |= !!(a = acTestInit(&P, &cz, &zk)) << 8;
        acFree(a);
      }
    }
    /* the signing context's zero, 2; a retention below one record, refused */
    q = P;
    q.mlsS = 0;
    bad |= (!dr && (acDerive(&q) || q.mlsS != 2)) << 20;
    q = P;
    q.retention = 1;
    bad |= (acDerive(&q) != -1) << 21;
    /* each of acDerive's refusals of the configuration and the suites,
     * one breach on a copy that derives: n under 3, past AC_SEATS or at
     * most 3t; no bandwidth; a loss of 100%; an mlsS past 8; no sign
     * role, or one without alloc, tsize, init or update, of h 0, or
     * wider than AC_HASH_MAX; no kdf role, or one wider than
     * AC_HASH_MAX; a sign role whose sign part passes the longest
     * message (sha3512 at 99% loss); a datagram no shard fits; no
     * commit role, or one without alloc, tsize, init or update, of h 0,
     * or wider than AC_HASH_MAX; and a datagram whose shards of a byte
     * hold no sign part.  And a rounds past the byte, which acDerive
     * derives and a test's knobs alone set */
    if (!dr) {
      struct acTest kr;
      struct acHash hs;
      struct acHash hk;
      unsigned int r;

      for (r = 0; r < 27; ++r) {
        q = P;
        q.self = 0;
        hs = r >= 21 && r <= 26 ? *P.commit : *P.sign;
        hk = *P.kdf;
        switch (r) {
        case 0:
        case 1:
        case 2:
          q.n = r;
          q.t = 0;
          break;
        case 3:
          q.n = AC_SEATS + 1;
          q.t = 0;
          q.retention = (unsigned long)-1;
          break;
        case 4:
          q.t = (q.n + 2) / 3;
          break;
        case 5:
          q.bwLimit = 0;
          break;
        case 6:
          q.lossPct = 100;
          break;
        case 7:
          q.mlsS = 9;
          break;
        case 8:
          q.sign = 0;
          break;
        case 9:
          hs.alloc = 0;
          break;
        case 10:
          hs.tsize = 0;
          break;
        case 11:
          hs.init = 0;
          break;
        case 12:
          hs.update = 0;
          break;
        case 13:
          hs.h = 0;
          hs.size = 1;
          break;
        case 14:
          for (hs.h = 1; 1U << hs.h <= AC_HASH_MAX; ++hs.h)
            ;
          hs.size = 1U << hs.h;
          q.mlsS = 1;
          break;
        case 15:
          q.kdf = 0;
          break;
        case 16:
          hk.size = AC_HASH_MAX + 1;
          q.kdf = &hk;
          break;
        case 17:
          q.sign = &Suites[4];
          q.lossPct = 99;
          break;
        case 18:
          q.dgramMax = 8;
          break;
        case 20:
          q.commit = 0;
          break;
        case 21:
          hs.alloc = 0;
          break;
        case 22:
          hs.tsize = 0;
          break;
        case 23:
          hs.init = 0;
          break;
        case 24:
          hs.update = 0;
          break;
        case 25:
          hs.h = 0;
          hs.size = 1;
          break;
        case 26:
          for (hs.h = 1; 1U << hs.h <= AC_HASH_MAX; ++hs.h)
            ;
          hs.size = 1U << hs.h;
          break;
        default:
          q.dgramMax = AC_TAG_SIZE(q.commit->size) + HALFSIPHASH_HSH_SZ + 7;
          break;
        }
        if (r >= 9 && r <= 14)
          q.sign = &hs;
        if (r >= 21 && r <= 26)
          q.commit = &hs;
        if (acDerive(&q) != -1) {
          fprintf(stderr, "the deployment's entry: acDerive's refusal %u not refused\n", r);
          bad |= 1U << 22;
        }
      }
      kr = zk;
      kr.rounds = 256;
      q = P;
      bad |= (acTestDerive(&q, &kr) != -1) << 23;
    }
    /* the ingress table at several memberships, the most t each allows,
     * at this run's datagram and loss and a physics every width derives:
     * 0 the floor, the trains of more than one fragment (two shards or
     * more, or parity, the most any class a part rides gives it, as
     * acParity's table says) that N - 1 senders' N - 1 units and
     * descriptions make, every message each sender's egress holds (256),
     * and one entry more; one below it refused, the floor taken */
    if (!dr) {
      static const unsigned char nv[] = { 3, 4, 7, 13, 20 };
      static const unsigned char pc[] = { AC_CLS_DIST, AC_CLS_LEG, AC_CLS_RCV };
      struct acTest kz;
      unsigned long pd0;
      unsigned int f;
      unsigned int r;
      unsigned int u;
      unsigned int pl;
      unsigned int pk;
      unsigned int pm0;
      unsigned int pmx;
      unsigned int j;
      unsigned int c;

      memset(&kz, 0, sizeof (kz));
      kz.shardDelayUs = -1;

      for (r = 0; r < sizeof (nv) / sizeof (nv[0]); ++r) {
        q = P;
        q.n = nv[r];
        q.t = (nv[r] - 1) / 3;
        q.self = 0;
        q.bwLimit = 2500000;
        q.delayMs = q.hostMs = q.burstMs = 0;
        q.retention = (unsigned long)-1;
        q.abandon = (unsigned int)-1;
        q.igrTable = 0;
        if (acDerive(&q)) {
          bad |= 1U << 25;
          continue;
        }
        /* the longest sign part (a payload's, or a rotation's carrying
         * the end: longer only beside a 64-byte sign role, where both
         * are many datagrams, so the count below is alike), the data
         * part, the description, each at the most of the classes it
         * rides (the description's the recover leg's alone); the rows
         * by class */
        for (u = j = 0; j < 3; ++j) {
          pl = j == 1 ? q.shardMax : j == 2 ? BITS(q.n) + q.n * q.commitSz
             : q.unitFixed > q.signSz + q.sigLen + 1 ? q.unitFixed : q.signSz + q.sigLen + 1;
          pk = (pl + q.hmacSz + q.shard - 1) / q.shard;
          for (pmx = 0, c = j == 2 ? 2 : 0; c < 3; ++c) {
            if (acTestPace(&q, &kz, AC_TAG_BYTE(pc[c], AC_KIND_BESIDE, j), pl, &pm0, &pd0))
              bad |= 1U << 25;
            if (pm0 > pmx)
              pmx = pm0;
          }
          u += pk + pmx > 1;
        }
        f = (q.n - 1) * ((q.n - 1) * u + 256) + 1;
        qk = q;
        qk.igrTable = f - 1;
        bad |= (q.igrTable != f || acDerive(&qk) != -1) << 25;
        qk = q;
        qk.igrTable = f;
        bad |= (acDerive(&qk) || qk.igrTable != f) << 25;
      }
    }
    printf("the ingress table at 3, 4, 7, 13 and 20 seats: its floor taken, one below it refused: %s\n",
           bad >> 25 & 1 ? "FAIL" : "ok");
    printf("the deployment's entry: acDerive with no knobs, acInit's refusals and its seat, the test entry's, acPar, acPub, every call's refusals, acAvailable's, acParity's, the signing context's default, a retention below one record, each of acDerive's refusals of the configuration and the suites, a rounds past the byte: %s\n", bad ? "FAIL" : "ok");
    if (bad) {
      fprintf(stderr, "the deployment's entry: 0x%x\n", bad);
      return (1);
    }
  }
  P.igrTable = igr;

  /* -O i: the making refused at each of its sites, one a seat: no
   * seat, the site reached; then a seat, the next site never reached */
  if (MemMake) {
    struct acTest mk;
    struct acCb cb;
    struct ac *a;
    unsigned int site;
    int bad;

    memset(&cb, 0, sizeof (cb));
    cb.chain = hChain;
    cb.message = hMessage;
    cb.released = hReleased;
    cb.send = hSend;
    cb.random = hRandom;
    cb.propose = hPropose;
    for (bad = 0, a = 0, site = 0; !a && site < 8 * sizeof (mk.memDone[0]); ++site) {
      mk = Knobs;
      mk.memOnce = 1;
      for (k = 0; k < AC_MEM_PATHS; ++k)
        mk.memDone[k] = ~0UL;
      mk.memDone[AC_MEM_MAKE] = ~(1UL << site);
      a = acTestInit(&P, &cb, &mk);
      bad |= !a != !!(mk.memDone[AC_MEM_MAKE] >> site & 1);
    }
    printf("the making refused at each of its %u sites, no seat at each, then a seat: %s\n", site - 1,
           bad || !a || site < 2 ? "FAIL" : "ok");
    acFree(a);
    if (bad || !a || site < 2)
      return (1);
  }

  /* the chain's genesis: public, dealt */
  rndBuf(genesis, CommitSz);

  /* The operator's deal: one secret per unordered pair, sliced for the
   * message HMAC, the framer's gate and the mask, and each seat's address.  The
   * identities are the seats' own -- the operator sees public keys only
   * -- so the deal is scattered as rosters once every seat has
   * published one.  Nothing touches disk; the operator's copy of the
   * mesh is wiped once the rosters are out. */
deal:
  if (!(mesh = calloc((unsigned long)N * N, AC_PSK))) {
    fprintf(stderr, "mesh allocation failed\n");
    return (1);
  }
  for (i = 0; i < N; ++i)
    for (k = i + 1; k < N; ++k) {
      rndBuf(MESH(i, k), AC_PSK);
      memcpy(MESH(k, i), MESH(i, k), AC_PSK);
    }
  for (i = 0; i < N; ++i) {
    memset(&listen[i], 0, sizeof (listen[i]));
    listen[i].sin_family = AF_INET;
    listen[i].sin_port = htons(BasePort + i);
    listen[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  }

  exitCode = 0;

  /* The seats start, each with its end of a socketpair to the operator;
   * each binds its wire, mints its identity and publishes its public
   * key.  The N reads are the barrier: no roster goes down until every
   * key is in. */
  for (i = 0; i < N; ++i) {
    int sv[2];

    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) {
      perror("socketpair");
      exitCode = 1;
      goto shutdown;
    }
    opFd[i] = sv[0];
    if (Exec) {
      struct opLink *k;

      /* an fd closed and given again: what named it names nothing, a
       * link closed */
      for (k = OpLink; k < OpLink + OpLinks; ++k) {
        if (k->fd == sv[0] || k->fd == sv[1])
          k->fd = -1;
        if (k->peer == sv[0] || k->peer == sv[1])
          k->peer = -1;
      }
      OpLink[OpLinks].fd = OpLink[OpLinks + 1].peer = sv[0];
      OpLink[OpLinks].peer = OpLink[OpLinks + 1].fd = sv[1];
      OpLinks += 2;
    }
    if (launchProcess(sv[1], i, &listen[i])) {
      opClose(sv[1]);
      fprintf(stderr, "launchProcess failed for seat %u\n", i);
      exitCode = 1;
      goto shutdown;
    }
  }
  for (i = 0; i < N; ++i)
    if (opRecv(opFd[i], &pub[i], sizeof (pub[i])) != sizeof (pub[i]) || !pub[i]) {
      fprintf(stderr, "seat %u failed before publishing its key\n", i);
      exitCode = 1;
      goto shutdown;
    }
  /* The rosters, one per seat: its row of the mesh and every other
   * seat's address and key. */
  for (i = 0; i < N; ++i) {
    struct roster *rs;
    unsigned int e;

    if (!(rs = malloc(sizeof (*rs) + N * sizeof (rs->e[0])))) {
      fprintf(stderr, "roster allocation failed for seat %u\n", i);
      exitCode = 1;
      goto shutdown;
    }
    rs->cnt = N - 1;
    memcpy(rs->genesis, genesis, CommitSz);
    for (e = 0, k = 0; k < N; ++k) {
      if (k == i)
        continue;
      rs->e[e].id = k;
      rs->e[e].addr = listen[k];
      memcpy(rs->e[e].psk, MESH(i, k), AC_PSK);
      memcpy(rs->e[e].pub, pub[k], SignSz);
      ++e;
    }
    if (!opSend(opFd[i], &rs, sizeof (rs))) {
      rosterDealloc(rs);
      fprintf(stderr, "seat %u refused its roster\n", i);
      exitCode = 1;
      goto shutdown;
    }
  }
  memset(mesh, 0, (unsigned long)N * N * AC_PSK);
  /* Every seat reports ready once its socket is bound and its framers
   * are up, then all get the go: every socket is bound before any seat
   * sends (a datagram to a port not yet bound is the kernel's loss, and
   * the reconciliation below counts every datagram). */
  for (i = 0; i < N; ++i) {
    unsigned char *tok;

    tok = 0;
    if (opRecv(opFd[i], &tok, sizeof (tok)) != sizeof (tok) || !tok) {
      fprintf(stderr, "seat %u failed before raising its framers\n", i);
      exitCode = 1;
      goto shutdown;
    }
    free(tok);
  }
  /* the go: an empty roster, the Store's own item kind */
  for (i = 0; i < N; ++i) {
    struct roster *rs;

    if (!(rs = malloc(sizeof (*rs)))) {
      exitCode = 1;
      goto shutdown;
    }
    rs->cnt = 0;
    if (!opSend(opFd[i], &rs, sizeof (rs))) {
      rosterDealloc(rs);
      fprintf(stderr, "seat %u refused the go\n", i);
      exitCode = 1;
      goto shutdown;
    }
  }

  {
    struct processResult *got[AC_SEATS];        /* kind 3: the seat's end */
    struct processResult *ctr[AC_SEATS];        /* kind 1: the counters at stop */
    struct processResult **sub;                 /* kind 0: [seat][instance] */
    struct memberResult **msg;                  /* kind 2: [seat][instance][member] */
    struct acCounters tot;
    struct acSeatCounters attr[AC_SEATS];       /* what every seat counted of each seat, summed */
    unsigned int dupIn[AC_SEATS];               /* each seat's re-sends received
                                                 * of what it held already */
    struct wire wtot;                           /* the harness's own, from the kind-1 records */
    unsigned char *expected;
    unsigned char h[AC_HASH_MAX];
    unsigned int sigAt0;                        /* seat 0's signature refusals: -f 7's */
    unsigned int otherAt0;                      /* and its parts refused unchecked */
    unsigned int lagZero;                       /* chain reports that entered 0 for seat N-1: the
                                                 * laggard's, or the dead seat's */
    unsigned int roundMost;                     /* the latest round any agreement
                                                 * decided at, any seat */
    unsigned int idleRows;                      /* -i: positions seat N-1
                                                 * launched on the others' rows */
    unsigned int otherRows;                     /* and the other seats */
    unsigned int byzIn;                         /* -b: positions the -b seat is in
                                                 * the subset of, after the first */
    unsigned int recoveredLast;                 /* positions seat N-1 DISCOVERed */
    unsigned int frozeAt;                       /* -Q: FrozeAt, RejoinMs,
                                                 * Rejoined read under FoldMu */
    unsigned long rejoinMs;
    int rejoined;
    int thawed;
    unsigned int byzDup;                        /* -b: the re-sends that reached the -b seat */
    unsigned int collected;
    unsigned int capped;
    unsigned int missing;
    unsigned int noEnd;
    unsigned int last;                  /* the positions judged: to the end, or -E's stop */
    int endOk;                          /* the chain's end, as the reports say it */
    int faulty;                         /* the seat is one of the run's faulty seats */
    unsigned int faultyCapped;          /* faulty seats capped: no end owed */
    unsigned int egrMsg;
    unsigned int igrMsg;
    unsigned int igrDcd;                        /* the framer's decodes that used parity */
    unsigned int igrRefused;
    unsigned int igrDupAll;
    unsigned int igrUnmarked;
    unsigned int igrRepeat;
    unsigned int igrHash;
    unsigned int malNamed;              /* -b 16384: the malformed arrivals counted to a sender */
    unsigned int egrFrg;
    unsigned int igrFrg;
    unsigned int wSent;
    unsigned int wRecv;
    unsigned int wUnread;
    unsigned int wStressed;
    unsigned int wDrain;
    unsigned int wRefused;
    unsigned int wNoBufs;
    unsigned int wPushed;
    unsigned int wPushSame;
    unsigned int dropped;
    unsigned int unitMax;
    unsigned int dealerIn;
    int allAgree;
    int allLinked;
    int allFolded;                              /* every link the fold of its report:
                                                 * the head, the subset, the hashes */
    unsigned char fold[AC_HASH_MAX + BITS(AC_SEATS) + AC_SEATS * AC_HASH_MAX];
    unsigned int foldLen;
    int allMessages;
    int allUniform;                             /* every member's message the same
                                                 * at every correct seat, or at none */
    unsigned int accompliceHit;                 /* -a: the dealer's payloads
                                                 * seat 0 found inconsistent */
    unsigned int budgetHit;                     /* -f: the dealer's payloads
                                                 * whose search spent its budget */
    unsigned int emptyHit;                      /* -f 18: the empty message delivered
                                                 * as the dealer's, seats by position */
    unsigned int triesMost;                     /* the most tries an honest dealer's message took */
    int lossless;
    unsigned long totSaid;

    memset(got, 0, sizeof (got));
    memset(ctr, 0, sizeof (ctr));
    memset(&tot, 0, sizeof (tot));
    memset(attr, 0, sizeof (attr));
    memset(dupIn, 0, sizeof (dupIn));
    memset(&wtot, 0, sizeof (wtot));
    sigAt0 = otherAt0 = 0;
    lagZero = 0;
    roundMost = 0;
    idleRows = otherRows = 0;
    byzIn = byzDup = 0;
    malNamed = 0;
    recoveredLast = 0;
    sub = 0;
    msg = 0;
    expected = 0;
    if (!(sub = calloc((unsigned long)N * Slots, sizeof (*sub)))
     || !(msg = calloc((unsigned long)N * Slots * N, sizeof (*msg)))
     || !(expected = malloc(BlobLen ? BlobLen : 1))) {
      fprintf(stderr, "report table allocation failed\n");
      exitCode = 1;
    }
    /* the seats' words, until every seat's end: the chain's and the
     * messages' reports by seat, instance and member as they flow */
    collected = 0;
    for (k = 0; collected < N;) {
      struct pollfd pf[AC_SEATS];
      unsigned char rec[sizeof (void *)];
      void *rp;
      struct resHdr *hd;
      unsigned int rl;

      for (i = 0; i < N; ++i) {
        pf[i].fd = opFd[i];
        pf[i].events = POLLIN;
        pf[i].revents = 0;
      }
      if (opPoll(pf, N) < 0) {
        if (errno == EINTR)
          continue;
        break;
      }
      /* one record a pass, the seats in turn */
      for (i = 0; i < N && !pf[(k + i) % N].revents; ++i)
        ;
      if (i == N)
        continue;
      i = (k + i) % N;
      k = i + 1;
      rl = opRecv(opFd[i], rec, sizeof (rec));
      if (!rl) {
        /* its link closed without its word: the seat has ended */
        opClose(opFd[i]);
        opFd[i] = -1;
        quiet[i] = 1;
        if (!got[i])
          ++collected;
        continue;
      }
      if (rl == 1 && rec[0] == 'Q')
        quiet[i] = 1;                   /* a seat that left early: quiet already */
      if (rl != sizeof (rec))
        continue;
      memcpy(&rp, rec, sizeof (rp));
      if (!rp)
        continue;
      hd = rp;
      if (hd->self < N)
        switch (hd->kind) {
        case 3:
          if (!got[hd->self]) {
            got[hd->self] = rp;
            ++collected;
            rp = 0;
          }
          break;
        case 1:
          if (!ctr[hd->self]) {
            ctr[hd->self] = rp;         /* a seat that left early: parked */
            rp = 0;
          }
          break;
        case 0:
          if (sub && hd->inst >= 1 && hd->inst <= Slots && !sub[hd->self * Slots + hd->inst - 1]) {
            sub[hd->self * Slots + hd->inst - 1] = rp;
            rp = 0;
          }
          break;
        case 2:
          if (msg && hd->inst >= 1 && hd->inst <= Slots && hd->member < N
           && !msg[(hd->self * Slots + hd->inst - 1) * N + hd->member]) {
            msg[(hd->self * Slots + hd->inst - 1) * N + hd->member] = rp;
            rp = 0;
          }
          break;
        default:
          break;
        }
      free(rp);
    }

    {
      unsigned int m1;
      unsigned int mu;
      unsigned long d1;
      unsigned long du;

      acTestPace(S, &Knobs, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_ECHO, 0), CommitSz, &m1, &d1);
      acTestPace(S, &Knobs, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_DATA), PartMax, &mu, &du);
      printf("\n--- ac results (N=%u t=%u T=%u D=%u L=%u%s S=%u/%u B=%u W=%u"
             " m=%u/%u d=%lu/%lu blob=%u sign=%s commit=%s kdf=%s sig=%u signpart=%u shard<=%u dgram=%u"
             " r=%u:%u patience=%u rounds=%u abandon=%u retention=%lu record<=%u igr=%u"
            ,N, MaxByz, Threshold
            ,DropPct
            ,DelayMs, DelayFixed ? "f" : ""
            ,SizeMs, SizeRowMs
            ,BurstLen
            ,BwLimit
            ,m1, mu, d1, du, BlobLen, Sign->name, Commit->name, Kdf->name, SigLen, UnitFixed, ShardMax, DgramMax
            ,TickMs, LegTickMs, Patience, Rounds, Abandon, Retention, RecMax, IgrTable ? IgrTable : P.igrTable);
    }
    if (Byz)
      printf(" byzantine=%u mask=%u", BzSeat, Byz);
    if (Fault)
      printf(" dealer=%u %s", N - 1,
             Fault == AC_FAULT_SHARD ? "shard-fault" : Fault == AC_FAULT_SHARE ? "share-fault"
             : Fault == AC_FAULT_GEOM ? "geometry-fault" : Fault == AC_FAULT_CT ? "ciphertext-fault"
             : Fault == AC_FAULT_SALT ? "salted-shares" : Fault == AC_FAULT_PAD ? "padding-fault"
             : Fault == AC_FAULT_TWOFACE ? "two-faced" : Fault == AC_FAULT_SPLIT ? "split"
             : Fault == AC_FAULT_TWOSLOT ? "two-slot" : Fault == AC_FAULT_REUSE ? "reused-slot"
             : Fault == AC_FAULT_BELOW ? "slot-below" : Fault == AC_FAULT_POOLS ? "two-valued"
             : Fault == AC_FAULT_TWOKEY ? "two-key" : Fault == AC_FAULT_SLOTZERO ? "slot-zero"
             : Fault == AC_FAULT_BOOK ? "second-rotation" : Fault == AC_FAULT_AGAIN ? "rotation-again"
             : Fault == AC_FAULT_EMPTY ? "empty-payload" : "shard-and-share-fault");
    printf(") ---\n");
    totSaid = 0;
    lossless = !Copies && !Older && !DropPct && !BurstLen && !Freeze && !(Byz & 16384)
            && !Cut && !CutEgr && !CutUnit && !CutAgr && !SplitM && !NLinks && !LapseAt && !StrandAt && !OwnOnly && !NoDesc && !LatePast && !PoolHold && Censor != 2;
    printf("instances %u, %u signings a context\n", Count, 1u << MlsS);
    allAgree = allLinked = allFolded = allMessages = allUniform = 1;
    accompliceHit = 0;
    budgetHit = 0;
    emptyHit = 0;
    triesMost = 0;
    capped = 0;
    missing = 0;
    noEnd = 0;
    unitMax = 0;
    dealerIn = 0;
    endOk = 1;
    faultyCapped = 0;
    /* the positions judged: -E's stop, else the most any seat that
     * stopped on its own folded, its end */
    for (last = StopAt, i = 0; !StopAt && i < N; ++i)
      if (got[i] && !got[i]->capped && got[i]->launched > last)
        last = got[i]->launched;
    for (i = 0; !last && i < N; ++i)    /* every seat capped: the longest chain any holds */
      if (got[i] && got[i]->launched > last)
        last = got[i]->launched;
    if (!last)
      last = Count;
    if (last > Slots)                   /* the reports kept; a seat past them fails its end below */
      last = Slots;
    for (i = 0; i < N; ++i) {
      if (!got[i]) {
        printf("seat %u: did not end%s\n", i, FAULTY(i) ? " (faulty: no end owed)" : "");
        if (FAULTY(i)) {
          ++faultyCapped;
          continue;
        }
        ++missing;
        ++noEnd;
        allAgree = allLinked = allMessages = 0;
        continue;
      }
      if (got[i]->unitLen > unitMax)
        unitMax = got[i]->unitLen;
      /* a faulty seat owes no end: one the others' answers to its own
       * lies keep busy past the cap is its cost, not the run's */
      faulty = FAULTY(i);
      if (got[i]->capped && !faulty)
        ++capped;
      else if (got[i]->capped)
        ++faultyCapped;
      printf("seat %u: launched %u of %u, %s at tick %u, head %02x%02x..%s\n", i,
             got[i]->launched, last, got[i]->capped ? "capped" : got[i]->exited ? "ended" : "stopped",
             got[i]->hdr.tick, got[i]->head[0], got[i]->head[1],
             Dead && i == N - 1 ? " (dead: cut past the cap)" : got[i]->capped && faulty ? " (faulty: no end owed)" : "");
    }
    /* the third window, read as an operator would, from the reports: a
     * cut seat capped at a position the every other seat has let the
     * record of go is beyond recovery, partitioned until the operator
     * intervenes, and is expected capped */
    if (((Cut && !CutAll && !Dead) || Freeze) && !QuietLeg && !QuietAsk
     && got[N - 1] && got[N - 1]->capped && got[N - 1]->launched < last && got[N - 1]->launched < Slots) {
      unsigned int at;

      at = got[N - 1]->launched;        /* the position it is at, 0-based */
      Partitioned = 1;
      for (i = 0; i < N - 1; ++i)
        if (!got[i] || !got[i]->ir[at].endTick)
          Partitioned = 0;
      if (Partitioned)
        printf("seat %u is at position %u, whose record every other seat has let go: partitioned, beyond the retention (expected capped)\n",
               N - 1, at + 1);
    }
    /* -O S: seat N-1's own memory refuses member m's search past its
     * keeping, so it holds m kept and unreported and launches nothing
     * past it, slow, not stopped, to the operator's stop: expected
     * capped, its counters judged below */
    /* -O Q: seat N-1 quiet from inside its own trace callback, at its
     * own value broadcast's leg abandoned, or inside an ask: a silence
     * to every other seat, one of t, expected capped */
    pthread_mutex_lock(&FoldMu);
    k = QuietTaken;
    pthread_mutex_unlock(&FoldMu);
    if ((QuietLeg || QuietAsk) && k && got[N - 1] && got[N - 1]->capped) {
      Quieted = 1;
      printf("seat %u quiet inside its %s, its reports from position %u on excused: one of t (expected capped)\n",
             N - 1, QuietLeg == 2 ? "next send, its own leg abandoned" : QuietLeg ? "trace callback at its own leg's abandon" : "ask", QuietAt);
    }
    if (RefuseEver && got[N - 1] && got[N - 1]->capped) {
      Stranded = 1;
      printf("seat %u folded %u positions, member %u of the last kept there unreported by its own memory: stranded (expected capped)\n",
             N - 1, got[N - 1]->launched, Refuse - 1);
    }
    /*
     * An instance at a time: its timing from the seats' ends, then each
     * seat's two reports as that seat gave them -- the chain's at the
     * fold, the messages' at each member's end -- and the test: every
     * seat's chain report says the same subset, the same hash for every
     * member and the same link; every member's message at every other
     * seat hashes to its reported hash, the same hash the chain report
     * carried, and is the blob the operator dealt that member -- the
     * dealer's under -f no message, its commitment inconsistent, or,
     * the ciphertext fault, the search exhausted; a rotation or a noop
     * member reported as that.
     */
    for (k = 0; k < last; ++k) {
      const struct instRes *base;
      const struct processResult *sbase;
      unsigned long puts;
      unsigned long gets;
      unsigned int lo[4];
      unsigned int hi[4];
      unsigned int ok;
      unsigned int j;

      base = 0;
      sbase = 0;
      puts = gets = 0;
      ok = 0;
      for (j = 0; j < 4; ++j) {
        lo[j] = ~0u;
        hi[j] = 0;
      }
      for (i = 0; i < N; ++i) {
        const struct instRes *ir;
        unsigned int v[4];

        if (!got[i])
          continue;
        ir = &got[i]->ir[k];
        if (!ir->launched || !ir->complete)
          continue;
        ++ok;
        puts += ir->puts;
        gets += ir->gets;
        v[0] = ir->launchTick;
        v[1] = ir->subsetTick;
        v[2] = ir->foldTick;
        v[3] = ir->endTick;
        for (j = 0; j < 4; ++j) {
          if (v[j] < lo[j])
            lo[j] = v[j];
          if (v[j] > hi[j])
            hi[j] = v[j];
        }
        if (!base)
          base = ir;
      }
      printf("instance %u: %u of %u seats complete", k + 1, ok, N);
      if (base) {
        printf("; rotations %u, noops %u, promoted %u", base->rot, base->noop, base->promo);
        printf("; launch %u-%u SUBSET %u-%u fold %u-%u let go %u-%u; puts %lu gets %lu",
               lo[0], hi[0], lo[1], hi[1], lo[2], hi[2], lo[3], hi[3], puts, gets);
      }
      printf("\n");
      /* the reports agreed against: an honest seat's, where one has a
       * subset, so a faulty seat's is judged against it and never it */
      for (i = 0; sub && !sbase && i < N; ++i)
        if (!FAULTY(i) && sub[i * Slots + k] && sub[i * Slots + k]->complete)
          sbase = sub[i * Slots + k];
      for (i = 0; i < N; ++i) {
        const struct processResult *sp;

        sp = sub ? sub[i * Slots + k] : 0;
        if (!sp && Dead && i == N - 1) {
          printf("  seat %u: dead\n", i);
          continue;
        }
        if (!sp && Partitioned && i == N - 1) {
          printf("  seat %u: partitioned\n", i);
          continue;
        }
        if (!sp && Stranded && i == N - 1) {
          printf("  seat %u: stranded\n", i);
          continue;
        }
        if ((!sp || !sp->complete) && Quieted && i == N - 1 && k + 1 >= QuietAt) {
          printf("  seat %u: quiet\n", i);
          continue;
        }
        if (!sp) {
          printf("  seat %u: no chain report%s\n", i, FAULTY(i) ? " (faulty: none owed)" : "");
          if (FAULTY(i))
            continue;
          ++missing;
          allAgree = allLinked = allMessages = 0;
          continue;
        }
        if (!sp->complete) {
          printf("  seat %u: no subset%s, reported at tick %u%s\n", i,
                 sp->ceiling ? ", the ACS seat stopped at the round ceiling" : "", sp->hdr.tick,
                 FAULTY(i) ? " (faulty: none owed)" : "");
          if (!FAULTY(i))
            allAgree = allLinked = allMessages = 0;
          continue;
        }
        /* the first report, the chain's: the chain hash before, the
         * subset's hashes in seat order, the chain hash after */
        printf("  seat %u: subset (%u/%u), %s at tick %u\n        %02x%02x..", i, sp->cnt, N,
               sp->stepped ? "folded" : "not folded", sp->hdr.tick, sp->prev[0], sp->prev[1]);
        for (j = 0; j < N; ++j) {
          if (!BIT_TST(RP_SUBSET(sp), j))
            continue;
          if (!BIT_TST(RP_KNOWN(sp), j)) {
            printf(":%u=unknown", j);
            allAgree = 0;
          } else if (RP_MKIND(sp)[j] == AC_ROTATION)
            printf(":%u=rotation%s:%02x%02x..", j, RP_ENDING(sp)[j] ? "+end" : "", RP_HASH(sp, j)[0], RP_HASH(sp, j)[1]);
          else if (RP_MKIND(sp)[j] == AC_NOOP)
            printf(":%u=noop%s", j, RP_ENDING(sp)[j] ? "+end" : "");
          else
            printf(":%u=%02x%02x..", j, RP_HASH(sp, j)[0], RP_HASH(sp, j)[1]);
        }
        printf(":%02x%02x..%s\n", sp->link[0], sp->link[1], sp->end ? " the end" : "");
        {
          unsigned int e;

          /* the end: at the first fold whose subset holds more than t
           * members carrying it, and no position after it */
          /* a correct member carries the end only once its seat has
           * called it, at its (n + j x step)-th fold, and only under
           * -E's callers */
          for (e = 0, j = 0; j < N; ++j) {
            e += BIT_TST(RP_SUBSET(sp), j) && RP_ENDING(sp)[j];
            if (BIT_TST(RP_SUBSET(sp), j) && RP_ENDING(sp)[j]
             && !FAULTY(j)
             && (j >= Callers || k + 1 <= QUOTA(j)) && !(EndInAsk && j == N - 1))
              endOk = 0;
          }
          if (sp->end != (e > MaxByz) || (got[i] && got[i]->endPos && (sp->end ? k + 1 != got[i]->endPos : k + 1 >= got[i]->endPos)))
            endOk = 0;
        }
        {
          unsigned int z;

          /* the seats whose value this seat had not accepted when its
           * patience ran out, or whose agreement it had not entered by
           * the report */
          for (z = 0, j = 0; j < N; ++j)
            if (!RP_ENTERED(sp)[j])
              printf("%s %u", z++ ? "" : "        entered 0 for seats", j);
          if (z)
            printf("\n");
          if (!RP_ENTERED(sp)[N - 1])
            ++lagZero;
          /* the round each seat's agreement decided at here: a phase is
           * three rounds, and a decision past the first phase is a
           * phase in doubt */
          printf("        decided at round");
          for (j = 0; j < N; ++j) {
            printf(" %u", RP_ROUND(sp)[j]);
            if (RP_ROUND(sp)[j] > roundMost)
              roundMost = RP_ROUND(sp)[j];
          }
          printf("\n");
        }
        if (k && i != BzSeat && BIT_TST(RP_SUBSET(sp), BzSeat))
          ++byzIn;                      /* -b: in the subset at an honest seat, after the first */
        if (!sbase)
          sbase = sp;
        else if (sp != sbase) {
          /* the book's move is agreed too: the same members promoted,
           * between seats that folded (an unfolded report promotes
           * nobody) */
          if (sp->cnt != sbase->cnt || memcmp(RP_SUBSET(sp), RP_SUBSET(sbase), BITS(N))
           || memcmp(sp->prev, sbase->prev, CommitSz)
           || (sp->stepped && sbase->stepped && memcmp(RP_PROMOTED(sp), RP_PROMOTED(sbase), N)))
            allAgree = 0;
          for (j = 0; j < N; ++j)
            if (BIT_TST(RP_SUBSET(sp), j)
             && (RP_MKIND(sp)[j] != RP_MKIND(sbase)[j] || RP_ENDING(sp)[j] != RP_ENDING(sbase)[j]
              || memcmp(RP_HASH(sp, j), RP_HASH(sbase, j), CommitSz)))
              allAgree = 0;
        }
        if ((!sp->stepped && !FAULTY(i)) || (sp->stepped && sp != sbase && memcmp(sp->link, sbase->link, CommitSz)))
          allLinked = 0;
        /* a reader of the reports folds the link for itself: the head,
         * the subset, and each member's hash in seat order, so the link
         * commits who the members were as well as what they said */
        if (sp->stepped) {
          const struct processResult *pp;

          /* the head: the dealt genesis at position 1, the link before
           * at every later one */
          pp = k ? sub[i * Slots + k - 1] : 0;
          if (k ? (!pp && !FAULTY(i)) || (pp && memcmp(sp->prev, pp->link, CommitSz)) : memcmp(sp->prev, genesis, CommitSz))
            allFolded = 0;
          memcpy(fold, sp->prev, CommitSz);
          memcpy(fold + CommitSz, RP_SUBSET(sp), BITS(N));
          foldLen = CommitSz + BITS(N);
          for (j = 0; j < N; ++j)
            if (BIT_TST(RP_SUBSET(sp), j)) {
              memcpy(fold + foldLen, RP_HASH(sp, j), CommitSz);
              foldLen += CommitSz;
            }
          hHash(fold, foldLen, h);
          if (memcmp(h, sp->link, CommitSz))
            allFolded = 0;
        }
        /* the second reports, the messages': the chain hash before the
         * instance, the member's hash, the message or why none */
        printf("        messages:");
        for (j = 0; j < N; ++j) {
          const struct memberResult *mp;
          unsigned char want;
          unsigned int q;

          if (!BIT_TST(RP_SUBSET(sp), j) || j == i)
            continue;
          mp = msg ? msg[(i * Slots + k) * N + j] : 0;
          /* the dealer's: no message, the commitment inconsistent,
           * where there is a part to spare (R > T) -- at T = R one bad
           * part is in every subset and the search exhausts -- or, the
           * ciphertext fault, the search exhausted; under -a a seat the
           * accomplice withheld from holds no T good parts and
           * exhausts, and so does seat 0, or the accomplice, whose last
           * pass came before the parts that make T good; its rotation
           * is a rotation.  Where the commitment's parts are dealt bad,
           * the try budget spent is the dealer's too: no message, shown
           * nothing either way, where enough bad shares make a K for
           * nearly every subset (-f 5 at thirteen seats) */
          want = AC_PASS;
          if (Fault && j == N - 1 && !RP_MKIND(sp)[j]) {
            ++dealerIn;
            if (Fault == AC_FAULT_CT
             || (Fault != AC_FAULT_PAD && !AC_FAULT_SPENT(Fault) && !AC_FAULT_SIGNING(Fault) && Fault != AC_FAULT_POOLS
              && Fault != AC_FAULT_BOOK && Fault != AC_FAULT_AGAIN && Fault != AC_FAULT_EMPTY && N - 1 == Threshold))
              want = AC_EXHAUSTED;
            else if (!AC_FAULT_SPENT(Fault) && !AC_FAULT_SIGNING(Fault) && Fault != AC_FAULT_POOLS && Fault != AC_FAULT_BOOK
                  && Fault != AC_FAULT_AGAIN && Fault != AC_FAULT_EMPTY)
              want = AC_INCONSISTENT;
          }
          if (!mp && Stranded && i == N - 1 && j == Refuse - 1) {
            printf(" %u=kept, unreported: stranded", j);
            continue;
          }
          if (!mp && Quieted && i == N - 1 && k + 1 >= QuietAt) {
            printf(" %u=unreported: quiet", j);
            continue;
          }
          if (!mp) {
            printf(" %u=no report%s", j, FAULTY(i) ? " (faulty: none owed)" : "");
            if (!FAULTY(i))
              allMessages = 0;
            continue;
          }
          printf(" %02x%02x..:%u=", mp->prev[0], mp->prev[1], j);
          if (mp->known && !mp->mkind)
            printf("%02x%02x..", mp->hash[0], mp->hash[1]);
          else if (!mp->known)
            printf("unknown");
          if (Accomplice && !i && j == N - 1 && mp->verdict == AC_INCONSISTENT)
            ++accompliceHit;
          if (want != AC_PASS && mp->verdict == AC_BUDGET)
            ++budgetHit;
          ok = (mp->verdict == want || (Accomplice && want == AC_INCONSISTENT && mp->verdict == AC_EXHAUSTED)
             || (want != AC_PASS && mp->verdict == AC_BUDGET))
            && !memcmp(mp->prev, sp->prev, CommitSz)
            && mp->known == 1 && mp->mkind == RP_MKIND(sp)[j];
          if (mp->mkind) {
            /* a rotation or a noop: its value, the hash the chain
             * report carries for it */
            if (memcmp(mp->value, RP_HASH(sp, j), CommitSz))
              ok = 0;
            printf("%s%s", mp->mkind == AC_ROTATION ? "rotation" : "noop", ok ? "" : " WRONG");
          } else if (mp->verdict == AC_PASS) {
            /* the message hashes to its reported hash, the same hash
             * the chain report carried, and is the blob dealt to j */
            hHash(mp->msg, mp->msgLen, h);
            if (memcmp(h, mp->hash, CommitSz) || memcmp(h, RP_HASH(sp, j), CommitSz))
              ok = 0;
            /* -f 18: the dealer's empty message, its first payload's */
            if (Fault == AC_FAULT_EMPTY && j == N - 1 && !mp->msgLen)
              ++emptyHit;
            else if (expected) {
              /* one of the blobs j proposed: the k-th, by its hash */
              for (q = 1; q <= QUOTA(j); ++q) {
                blobFill(j, q, expected);
                hHash(expected, BlobLen, h);
                if (!memcmp(h, mp->hash, CommitSz))
                  break;
              }
              if (q > QUOTA(j) || mp->msgLen != BlobLen || memcmp(mp->msg, expected, BlobLen))
                ok = 0;
            }
            /* a consistent commitment: no held leaf is off it */
            for (q = 0; q < N - 1; ++q)
              if (BIT_TST(mp->badShares, q) || BIT_TST(mp->badShards, q))
                ok = 0;
            if (!(Fault && j == N - 1) && mp->tries > triesMost)
              triesMost = mp->tries;
            printf("=%u bytes%s", mp->msgLen, ok ? "" : " WRONG");
          } else {
            /* the leaves named are the fault's and no other: shard 0
             * for -f 1, share 0 for -f 2, shares 0..R-T-1 for -f 5,
             * data shard T-1 for -f 6, none for the rest and for every
             * honest member; each named iff held at the report.  -f 5
             * flips another byte of each salted share, so a subset
             * mixing good and salted shares has one share's error in a
             * byte, never zero at the secret's point: no such subset
             * gives the key while R - T is at most the share's 32 bytes */
            for (q = 0; q < N - 1; ++q) {
              int share;
              int shard;
              int badShare;
              int badShard;

              share = BIT_TST(mp->badShares, q) != 0;
              shard = BIT_TST(mp->badShards, q) != 0;
              badShard = Fault && j == N - 1
                      && ((Fault == AC_FAULT_SHARD && q == 0) || (Fault == AC_FAULT_BOTH && q == 0)
                       || (Fault == AC_FAULT_PAD && q == Threshold - 1));
              badShare = Fault && j == N - 1
                      && ((Fault == AC_FAULT_SHARE && q == 0) || (Fault == AC_FAULT_BOTH && q == 1)
                       || (Fault == AC_FAULT_SALT && q < N - 1 - Threshold));
              if (mp->verdict == AC_INCONSISTENT
               && (shard != (badShard && BIT_TST(mp->heldShards, q) != 0)
                || share != (badShare && BIT_TST(mp->heldShares, q) != 0)))
                ok = 0;
            }
            printf("=%s %u/%u shares %u/%u shards %u tries%s", verdictName(mp->verdict),
                   mp->shares, Threshold, mp->shards, Threshold, mp->tries, ok ? "" : " WRONG");
            for (q = 0; q < N - 1; ++q)
              if (BIT_TST(mp->badShares, q))
                printf(" bad-share-leaf-%u", q);
            for (q = 0; q < N - 1; ++q)
              if (BIT_TST(mp->badShards, q))
                printf(" bad-shard-leaf-%u", q);
          }
          if (!ok)
            allMessages = 0;
        }
        printf("\n");
      }
      /* each member's message the same bytes at every correct seat that
       * reported it, or a message at none: the dealer of -f, its
       * accomplice of -a, the seat of -b and the censor of -C are the
       * faulty seats */
      if (msg)
        for (j = 0; j < N; ++j) {
          const struct memberResult *mp;
          const struct memberResult *m0;
          unsigned int pass;
          unsigned int none;
          int differ;

          for (m0 = 0, pass = none = 0, differ = 0, i = 0; i < N; ++i) {
            if (i == j || FAULTY(i) || !(mp = msg[(i * Slots + k) * N + j]) || mp->mkind)
              continue;
            if (mp->verdict != AC_PASS)
              ++none;
            else {
              if (!m0)
                m0 = mp;
              else if (mp->msgLen != m0->msgLen || memcmp(mp->msg, m0->msg, mp->msgLen))
                differ = 1;
              ++pass;
            }
          }
          if ((pass && none) || differ) {
            printf("  member %u: a message at %u correct seats%s and none at %u: NOT UNIFORM\n",
                   j, pass, differ ? ", not the same bytes," : "", none);
            allUniform = 0;
          }
        }
    }
    /* the chain's end: every seat that stopped on its own reports it at
     * one position, that link its head, one final hash at all; under
     * -E, with t seats or fewer calling it, no seat reports one */
    {
      const struct processResult *e0;

      for (e0 = 0, i = 0; i < N; ++i) {
        if (!got[i] || got[i]->capped)
          continue;
        if (StopAt ? got[i]->endPos != 0 : !got[i]->exited || got[i]->endPos != got[i]->launched)
          endOk = 0;
        else if (!StopAt && !e0)
          e0 = got[i];
        else if (!StopAt && (got[i]->endPos != e0->endPos || memcmp(got[i]->head, e0->head, CommitSz)))
          endOk = 0;
      }
      if (StopAt)
        printf("seats 0..%u alone call the end: no link carries it from more than t members, and no seat reports one: %s\n",
               Callers - 1, endOk ? "ok" : "FAIL");
      else
        printf("the chain's end: every seat that ended stopped on its own at one position, %u, the first whose subset holds more than t members carrying it, one final hash %02x%02x..: %s\n",
               e0 ? e0->endPos : 0, e0 ? e0->head[0] : 0, e0 ? e0->head[1] : 0, endOk && e0 ? "ok" : "FAIL");
      if (!endOk || (!StopAt && !e0))
        exitCode = 1;
      pthread_mutex_lock(&FoldMu);
      k = ApiLate;
      pthread_mutex_unlock(&FoldMu);
      printf("a deal and a second go after the go refused at every seat, nothing to propose for at the chain's last link,"
             " the position in hand inside an ask, the counters read inside a report: %s\n",
             k ? "FAIL" : "ok");
      if (k)
        exitCode = 1;
      /* -R: the operator's next genesis is a final hash more than t
       * seats report alike, so a correct seat's: here the first ended
       * seat's, counted across every seat's report */
      if (reboot && e0) {
        unsigned int alike;

        for (alike = 0, i = 0; i < N; ++i)
          alike += got[i] && got[i]->exited && got[i]->endPos && !memcmp(got[i]->head, e0->head, CommitSz);
        memcpy(next, e0->head, CommitSz);
        printf("the next chain's genesis: the final hash %02x%02x.., reported alike by %u seats, more than t: %s\n",
               next[0], next[1], alike, alike > MaxByz ? "ok" : "FAIL");
        if (alike <= MaxByz)
          exitCode = 1;
      } else if (reboot)
        exitCode = 1;
      /* a second chain: every seat's position 1 headed by the first's
       * final hash, a faulty seat's where it gives one, and seat N-1 a
       * member of an honest seat's subsets */
      if (rebooted) {
        unsigned int in;
        unsigned int from;
        unsigned int owed;
        unsigned int h0;

        for (from = owed = 0, i = 0; i < N; ++i)
          if (!FAULTY(i) || (sub && sub[i * Slots])) {
            ++owed;
            from += sub && sub[i * Slots] && !memcmp(sub[i * Slots]->prev, next, CommitSz);
          }
        for (h0 = 0; h0 < N - 1 && FAULTY(h0); ++h0)
          ;
        for (in = 0, k = 0; k < last; ++k)
          in += sub && sub[h0 * Slots + k] && sub[h0 * Slots + k]->complete && BIT_TST(RP_SUBSET(sub[h0 * Slots + k]), N - 1);
        printf("the chain from the last one's final hash %02x%02x..: position 1 headed by it at %u of %u seats owing it; seat %u%s a member of %u of seat %u's %u subsets: %s\n",
               next[0], next[1], from, owed, N - 1, wasDead ? ", dead in the last," : "", in, h0, last, from == owed && in ? "ok" : "FAIL");
        if (from != owed || !in)
          exitCode = 1;
      }
    }
    printf("every seat reports the same subset, the same hash for every member and the same link at every instance: %s\n",
           allAgree && allLinked ? "ok" : "FAIL");
    printf("every link the fold of its report, the head, the subset and the members' hashes, and every head the link before, the genesis at position 1: %s\n", allFolded ? "ok" : "FAIL");
    if (!allFolded)
      exitCode = 1;
    printf("every member's message the same bytes at every correct seat, or at none: %s\n", allUniform ? "ok" : "FAIL");
    if (!allUniform)
      exitCode = 1;
    /* -a: seat 0 held T good parts, the accomplice's among them, and
     * reproduced the hash at least once, else the arm did not run */
    if (Accomplice) {
      printf("the dealer's payloads seat 0 reproduced and found inconsistent: %u%s\n", accompliceHit,
             accompliceHit ? "" : ": the arm did not run, FAIL");
      if (!accompliceHit)
        exitCode = 1;
    }
    /* an honest dealer's pool is one polynomial and one message: the
     * search finds it in about a try a part, whatever the pool's size
     * and however its parts arrived, all at once to a seat cut from
     * them among them */
    printf("the most tries an honest dealer's message took: %u (at most 4N = %u): %s\n",
           triesMost, 4 * N, triesMost <= 4 * N ? "ok" : "FAIL");
    if (triesMost > 4 * N)
      exitCode = 1;
    printf("every member's message at every other seat hashes to its reported hash and is its blob%s: %s\n",
           !Fault ? "" : Fault == AC_FAULT_CT ? " (the dealer's: no message, the search exhausted)"
           : Fault == AC_FAULT_TWOFACE ? " (the dealer's: its apex in a rotation's shape refused at seat 0, the message from the legs)"
           : Fault == AC_FAULT_SPLIT ? " (the dealer's: its apex signed by its successor refused at seat 0, the message from the legs)"
           : Fault == AC_FAULT_TWOSLOT ? " (the dealer's: its apex signed at a second slot refused at seat 0, the message from the legs)"
           : Fault == AC_FAULT_TWOKEY ? " (the dealer's: its header signed under its successor refused at seat 0, the message from the legs)"
           : Fault == AC_FAULT_SLOTZERO ? " (the dealer's: its apex signed at slot 0 refused at seat 0 by the slot, the message from the legs)"
           : Fault == AC_FAULT_REUSE ? " (the dealer's: the payload at its first payload's slot in no subset)"
           : Fault == AC_FAULT_BELOW ? " (the dealer's: the payload below its second payload's slot in no subset)"
           : Fault == AC_FAULT_POOLS ? " (the dealer's: its first value, seats 0..t-1 dealt the second's (initial, v), the message from the legs)"
           : Fault == AC_FAULT_EMPTY ? " (the dealer's first payload the empty message)"
           : N - 1 == Threshold && Fault != AC_FAULT_PAD ? " (the dealer's: no message, one bad part is in every subset at T = R)"
           : " (the dealer's: no message, its commitment inconsistent)", allMessages ? "ok" : "FAIL");
    if (budgetHit)
      printf("the dealer's payloads whose search spent its try budget, no message: %u\n", budgetHit);
    /* -f 18: the empty message the dealer's at one position, at every
     * other seat that folded it */
    if (Fault == AC_FAULT_EMPTY) {
      printf("the dealer's payload of the empty message delivered at %u seats' folds: %s\n", emptyHit,
             emptyHit ? "ok" : "the arm did not run, FAIL");
      if (!emptyHit)
        exitCode = 1;
    }
    if (Fault && !dealerIn) {
      /* a geometry dealer is refused at receive where its leaves are
       * mis-bound and can fall out; any other dealer's units verify
       * everywhere, and a subset without its payload is the test not
       * run */
      printf("the dealer %u's payload is in no seat's subset%s\n", N - 1,
             Fault == AC_FAULT_GEOM ? ": its fault was refused at receive"
             : AC_FAULT_SIGNING(Fault) || Fault == AC_FAULT_POOLS ? ": FAIL, t seats' refusal cannot keep it out"
             : ": FAIL, its units verify everywhere");
      if (Fault != AC_FAULT_GEOM)
        exitCode = 1;
    }
    printf("Ending: %u of %u seats ended, every report of an honest seat's judged above, %u capped%s, %u faulty capped or unended (no end owed), %u honest reports missing\n",
           N - capped - faultyCapped - noEnd, N, capped, Dead ? " (the dead seat, expected)" : Partitioned ? " (the partitioned seat, expected)"
           : Stranded ? " (the stranded seat, expected)" : Quieted ? " (the quiet seat, expected)" : "",
           faultyCapped, missing);
    if (!allAgree || !allMessages || !allLinked || capped != (Dead || Partitioned || Stranded || Quieted ? 1u : 0u) || missing)
      exitCode = 1;

    /* Let what the last report's tick put on the wire land before the
     * counters are read: ten ticks for the framer pipelines, plus the
     * declared delay (-L, twice) and the longest shard train (-d) a
     * framer may still be pacing.  A wait sized from the declared
     * physics, so the reconciliation below can be exact; no seat waits
     * on it. */
    {
      struct timespec ts;
      unsigned long ms;
      unsigned int m;
      unsigned long d;

      acTestPace(S, &Knobs, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_BESIDE, AC_PART_DATA), PartMax, &m, &d);
      ms = (unsigned long)TickMs * 10 + 2UL * DelayMs
         + ((PartMax + Shard - 1) / Shard + m + 1) * d / 1000;
      ts.tv_sec = ms / 1000;
      ts.tv_nsec = (long)(ms % 1000) * 1000000L;
      if (Exec) {
        unsigned long until;
        unsigned long p;

        /* by pieces of 1000 s, each under half a 32-bit clock in us */
        for (; ms; ms -= p)
          for (p = ms < 1000000UL ? ms : 1000000UL, until = ExecT + p * 1000UL; execStep(1, until);)
            ;
      } else
        nanosleep(&ts, 0);
    }
    /* The stop, two words: Q, and every seat stops talking, sends what
     * its framer still has and says Q back; then D, and every seat
     * counts what is still in its socket and sends its counters. */
    {
    unsigned char rec[sizeof (void *)];
    struct processResult *rp;
    unsigned int rl;

    for (i = 0; i < N; ++i)
      if (!quiet[i] && opFd[i] >= 0)
        opSend(opFd[i], "Q", 1);
    for (;;) {
      for (collected = 0, i = 0; i < N; ++i)
        collected += quiet[i] ? 1 : 0;
      if (collected == N)
        break;
      {
        struct pollfd pf[AC_SEATS];

        for (i = 0; i < N; ++i) {
          pf[i].fd = opFd[i];
          pf[i].events = POLLIN;
          pf[i].revents = 0;
        }
        if (opPoll(pf, N) < 0 && errno != EINTR)
          break;
        for (i = 0; i < N && !pf[i].revents; ++i)
          ;
        if (i == N)
          continue;
        if (!(rl = opRecv(opFd[i], rec, sizeof (rec)))) {
          opClose(opFd[i]);               /* the seat has ended */
          opFd[i] = -1;
          quiet[i] = 1;
          continue;
        }
      }
      if (rl == 1 && rec[0] == 'Q')
        quiet[i] = 1;
      else if (rl == sizeof (rec)) {
        memcpy(&rp, rec, sizeof (rp));
        free(rp);                       /* a report after the end: the operator's no more */
      }
    }
    for (i = 0; i < N; ++i)
      if (opFd[i] >= 0)
        opSend(opFd[i], "D", 1);
    for (;;) {
      for (collected = 0, i = 0; i < N; ++i)
        collected += ctr[i] || opFd[i] < 0 ? 1 : 0;
      if (collected == N)
        break;
      {
        struct pollfd pf[AC_SEATS];

        for (i = 0; i < N; ++i) {
          pf[i].fd = opFd[i];
          pf[i].events = POLLIN;
          pf[i].revents = 0;
        }
        if (opPoll(pf, N) < 0 && errno != EINTR)
          break;
        for (i = 0; i < N && !pf[i].revents; ++i)
          ;
        if (i == N)
          continue;
        if (!(rl = opRecv(opFd[i], rec, sizeof (rec)))) {
          opClose(opFd[i]);               /* the seat has ended */
          opFd[i] = -1;
          quiet[i] = 1;
          continue;
        }
      }
      if (rl != sizeof (rec))
        continue;
      memcpy(&rp, rec, sizeof (rp));
      if (rp && rp->hdr.self < N && rp->hdr.kind == 1 && !ctr[rp->hdr.self])
        ctr[rp->hdr.self] = rp;
      else
        free(rp);
    }
    }
    /* The class counters, one cut per seat at the stop (the report's
     * copy is an earlier cut; a seat that never answered the stop
     * leaves its report's). */
    for (igrDcd = 0, i = 0; i < N; ++i) {
      const struct acCounters *c;
      unsigned int j;

      if (!ctr[i] && !got[i])
        continue;
      c = ctr[i] ? &ctr[i]->c : &got[i]->c;
      igrDcd += ctr[i] ? ctr[i]->ic.dcd : got[i]->ic.dcd;
      if (!i) {
        sigAt0 = c->unitBad[AC_UNIT_SIG];
        otherAt0 = c->partOther;
      }
      if (i == BzSeat)
        byzDup = c->dupInitial + c->dupDunit + c->dupXunit;
      tot.inAcs += c->inAcs;
      tot.inDist += c->inDist;
      tot.inLeg += c->inLeg;
      tot.inDunit += c->inDunit;
      tot.inXunit += c->inXunit;
      tot.dupDunit += c->dupDunit;
      tot.dupXunit += c->dupXunit;
      tot.shardAhead += c->shardAhead;
      tot.shardOther += c->shardOther;
      tot.dupInitial += c->dupInitial;
      tot.copy += c->copy;
      tot.authRun += c->authRun;
      tot.igrAuth += c->igrAuth;
      {
        unsigned int w0;
        unsigned int w1;
        unsigned int w2;

        for (w0 = 0; w0 < 3; ++w0)
          for (w1 = 0; w1 < 4; ++w1)
            for (w2 = 0; w2 < 4; ++w2)
              totSaid += c->said[w0][w1][w2];
      }
      tot.initOther += c->initOther;
      tot.unitSent += c->unitSent;
      for (j = 0; j < sizeof (tot.unitBad) / sizeof (tot.unitBad[0]); ++j)
        tot.unitBad[j] += c->unitBad[j];
      tot.secondApex += c->secondApex;
      tot.partOther += c->partOther;
      tot.signReplaced += c->signReplaced;
      tot.asmAlloc += c->asmAlloc;
      tot.noInstance += c->noInstance;
      tot.future += c->future;
      tot.aheadFull += c->aheadFull;
      tot.aheadDup += c->aheadDup;
      tot.replayed += c->replayed;
      tot.rowMem += c->rowMem;
      tot.ownMem += c->ownMem;
      tot.sweepAge[0] += c->sweepAge[0];
      if (c->replayMost > tot.replayMost)
        tot.replayMost = c->replayMost;
      tot.recorded += c->recorded;
      tot.recoverStarts += c->recoverStarts;
      tot.repeated += c->repeated;
      tot.descAlone += c->descAlone;
      tot.descBehind += c->descBehind;
      tot.legPast += c->legPast;
      tot.unitPast += c->unitPast;
      tot.unitLate += c->unitLate;
      tot.heldRepeated += c->heldRepeated;
      tot.recovered += c->recovered;
      tot.placed += c->placed;
      tot.kept += c->kept;
      tot.keptMembers += c->keptMembers;
      tot.keptPassed += c->keptPassed;
      tot.keptNow += c->keptNow;
      if (c->placedAfter > tot.placedAfter)
        tot.placedAfter = c->placedAfter;
      tot.rcvRefused += c->rcvRefused;
      tot.slotReused += c->slotReused;
      tot.offsetReplay += c->offsetReplay;
      tot.hwLate += c->hwLate;
      tot.lateUnit += c->lateUnit;
      tot.recCopy += c->recCopy;
      tot.recUnits += c->recUnits;
      tot.lateDist += c->lateDist;
      tot.latePast += c->latePast;
      tot.lateWord += c->lateWord;
      tot.recCopyNoRoom += c->recCopyNoRoom;
      tot.launchOnRows += c->launchOnRows;
      if (i == N - 1) {
        recoveredLast = c->recovered;
        idleRows = c->launchOnRows;
      } else
        otherRows += c->launchOnRows;
      tot.routedUnit += c->routedUnit;
      tot.stopped += c->stopped;
      tot.notInitiator += c->notInitiator;
      tot.malformed += c->malformed;
      tot.loss += c->loss;
      tot.lossUnit += c->lossUnit;
      tot.qDrop += c->qDrop;
      tot.replyEcho += c->replyEcho;
      tot.replyReady += c->replyReady;
      tot.aheadMem += c->aheadMem;
      tot.sendRefused += c->sendRefused;
      tot.passLong += c->passLong;
      tot.proposeLong += c->proposeLong;
      tot.noSubset += c->noSubset;
      if (c->subsetMost > tot.subsetMost)
        tot.subsetMost = c->subsetMost;
      if (c->overUs > tot.overUs)
        tot.overUs = c->overUs;
      if (c->legCycMost > tot.legCycMost)
        tot.legCycMost = c->legCycMost;
      tot.legCycSum += c->legCycSum;
      tot.legCycs += c->legCycs;
      if (c->agreeCycMost > tot.agreeCycMost)
        tot.agreeCycMost = c->agreeCycMost;
      tot.agreeCycSum += c->agreeCycSum;
      tot.agreeCycs += c->agreeCycs;
      tot.retained += c->retained;
      tot.retainedBytes += c->retainedBytes;
      if (c->retainedMost > tot.retainedMost)
        tot.retainedMost = c->retainedMost;
      tot.released += c->released;
      /* what seat i counted of each other seat, by the sender the tier
       * verified or the signer: summed, the window ticks the newest */
      for (j = 0; j < N; ++j) {
        const struct acSeatCounters *a;
        unsigned int q;

        a = ctr[i] ? &ctr[i]->sc[j] : &got[i]->sc[j];
        if (a->liveTick > attr[j].liveTick)
          attr[j].liveTick = a->liveTick;
        if (a->recordTick > attr[j].recordTick)
          attr[j].recordTick = a->recordTick;
        if (a->heldTick > attr[j].heldTick)
          attr[j].heldTick = a->heldTick;
        if (a->rttLeast > attr[j].rttLeast)
          attr[j].rttLeast = a->rttLeast;
        if (a->rttMost > attr[j].rttMost)
          attr[j].rttMost = a->rttMost;
        attr[j].rtts += a->rtts;
        attr[j].live += a->live;
        attr[j].authBad += a->authBad;
        attr[j].recorded += a->recorded;
        attr[j].shardOther += a->shardOther;
        attr[j].held += a->held;
        attr[j].heldFull += a->heldFull;
        attr[j].swept += a->swept;
        attr[j].sweptTurn += a->sweptTurn;
        attr[j].resent += a->resent;
        dupIn[i] += a->resent;
        attr[j].replied += a->replied;
        attr[j].noInstance += a->noInstance;
        attr[j].stopped += a->stopped;
        attr[j].loss += a->loss;
        attr[j].malformed += a->malformed;
        attr[j].notInitiator += a->notInitiator;
        attr[j].initOther += a->initOther;
        attr[j].partOther += a->partOther;
        attr[j].rcvRefused += a->rcvRefused;
        for (q = 0; q < sizeof (a->unitBad) / sizeof (a->unitBad[0]); ++q)
          attr[j].unitBad[q] += a->unitBad[q];
        attr[j].secondApex += a->secondApex;
        attr[j].signReplaced += a->signReplaced;
        attr[j].slotReused += a->slotReused;
        attr[j].offsetReplay += a->offsetReplay;
      }
      if (ctr[i]) {
        wtot.cut += ctr[i]->w.cut;
        wtot.cutUnit += ctr[i]->w.cutUnit;
        wtot.censored += ctr[i]->w.censored;
        wtot.held += ctr[i]->w.held;
        wtot.faultDealt += ctr[i]->w.faultDealt;
        wtot.valOther += ctr[i]->w.valOther;
        wtot.booked += ctr[i]->w.booked;
        wtot.descGone += ctr[i]->w.descGone;
        wtot.qGrown += ctr[i]->w.qGrown;
        wtot.keptGrown += ctr[i]->w.keptGrown;
        wtot.replySkipped += ctr[i]->w.replySkipped;
        wtot.remakeInHand += ctr[i]->w.remakeInHand;
        wtot.letGoStep += ctr[i]->w.letGoStep;
        wtot.letGoHand += ctr[i]->w.letGoHand;
        wtot.letGoOwed += ctr[i]->w.letGoOwed;
        wtot.saidFalse += ctr[i]->w.saidFalse;
        wtot.saidAgain += ctr[i]->w.saidAgain;
        wtot.pastFirst += ctr[i]->w.pastFirst;
        wtot.ownPast += ctr[i]->w.ownPast;
        for (j = 0; j < 3; ++j)
          wtot.sweptSoon[j] += ctr[i]->w.sweptSoon[j];
        wtot.drained += ctr[i]->w.drained;
        for (j = 0; j < 16; ++j)
          wtot.sweptAgain[j >> 2][j & 3] += ctr[i]->w.sweptAgain[j >> 2][j & 3];
        wtot.lost += ctr[i]->w.lost;
        wtot.keptGrownLeave += ctr[i]->w.keptGrownLeave;
        wtot.dataBeside += ctr[i]->w.dataBeside;
        for (j = 0; j < sizeof (wtot.unlikeHeld) / sizeof (wtot.unlikeHeld[0][0]); ++j)
          wtot.unlikeHeld[j >> 1][j & 1] += ctr[i]->w.unlikeHeld[j >> 1][j & 1];
        wtot.legReplaced += ctr[i]->w.legReplaced;
        wtot.offReplaced += ctr[i]->w.offReplaced;
        wtot.searchOther[0] += ctr[i]->w.searchOther[0];
        wtot.searchOther[1] += ctr[i]->w.searchOther[1];
        wtot.recDataNone += ctr[i]->w.recDataNone;
        wtot.legUnderOther += ctr[i]->w.legUnderOther;
        wtot.recValOther += ctr[i]->w.recValOther;
        wtot.byzOld += ctr[i]->w.byzOld;
        wtot.slotKind += ctr[i]->w.slotKind;
        wtot.sigShape += ctr[i]->w.sigShape;
        wtot.descAt |= ctr[i]->w.descAt;
        wtot.unprovedAt |= ctr[i]->w.unprovedAt;
        wtot.heldOther += ctr[i]->w.heldOther;
        wtot.tagPred += ctr[i]->w.tagPred;
        wtot.tagBad += ctr[i]->w.tagBad;
        wtot.byz += ctr[i]->w.byz;
        wtot.withheld += ctr[i]->w.withheld;
        wtot.notGiven += ctr[i]->w.notGiven;
        wtot.hwEarly += ctr[i]->w.hwEarly;
        wtot.hwMissing += ctr[i]->w.hwMissing;
        wtot.hwPos += ctr[i]->w.hwPos;
        wtot.hwMoved += ctr[i]->w.hwMoved;
        wtot.hwSplit += ctr[i]->w.hwSplit;
        wtot.hwStale += ctr[i]->w.hwStale;
        wtot.hwAgain += ctr[i]->w.hwAgain;
      }
    }
    printf("per seat at the stop, the longest agreement in ticks / the most positions live:");
    for (i = 0; i < N; ++i) {
      const struct acCounters *c;

      if (!ctr[i] && !got[i])
        continue;
      c = ctr[i] ? &ctr[i]->c : &got[i]->c;
      printf(" %u: %u/%u", i, c->subsetMost, c->liveMost);
    }
    printf("\n");
    printf("the tick %u ms, the exchange's %u, the base tick %u; patience %u, a round's %u\n", TickMs, LegTickMs, BaseTickMs,
           Patience, RowPatience);
    for (i = 0; i < N; ++i) {
      unsigned int j;

      if (!ctr[i] && !got[i])
        continue;
      printf("  seat %u: passes between two ticks %u; to each seat, said again by a sweep and of it in them,"
             " and first said by the step a sweep completed:", i, ctr[i] ? ctr[i]->c.rowPasses : got[i]->c.rowPasses);
      for (j = 0; j < N; ++j)
        if (j != i)
          printf("  %u: %u, %u, %u", j, ctr[i] ? ctr[i]->sc[j].swept - ctr[i]->sc[j].sweptTurn
                 : got[i]->sc[j].swept - got[i]->sc[j].sweptTurn,
                 ctr[i] ? ctr[i]->sc[j].sweptRow : got[i]->sc[j].sweptRow,
                 ctr[i] ? ctr[i]->sc[j].sweptTurn : got[i]->sc[j].sweptTurn);
      printf("\n");
    }
    printf("\n--- ingress by class ---\n");
    printf("acs %u  dist %u  leg %u  dunit parts %u (dup %u)  xunit parts %u (dup %u)"
           "  parts sent %u  unit %u bytes  shard ahead of its sign %u (another %u)\n",
           tot.inAcs, tot.inDist, tot.inLeg, tot.inDunit, tot.dupDunit,
           tot.inXunit, tot.dupXunit, tot.unitSent, unitMax, tot.shardAhead, tot.shardOther);
    printf("INITIAL already fed %u  INITIAL under another value than the held unit's %u  replies said: echo %u ready %u\n",
           tot.dupInitial, tot.initOther, tot.replyEcho, tot.replyReady);
    printf("messages said %lu  refused unproved, held already %u  HMACs run %u, failed %u\n",
           totSaid, tot.copy, tot.authRun, tot.igrAuth);
    /* -J: what a copy cost is the point: an HMAC for what was said and
     * none for what the network said again.  A proof that fails records
     * nothing, so the network's copy of it is paid again: what is held
     * to the messages said is the HMACs that proved */
    if ((Copies || Older) && (!tot.copy || tot.authRun - tot.igrAuth > totSaid)) {
      printf("copies of datagrams: %u refused unproved and %u HMACs proved for %lu messages said: FAIL\n",
             tot.copy, tot.authRun - tot.igrAuth, totSaid);
      exitCode = 1;
    }
    /* -I: an old copy starts no recover legs where its sender's later word
     * says it needs none, and none once they are heard, so a seat at a
     * position draws a set of each other seat, and only the positions a
     * seat stopped at can: the pause's, the end's, and the one in hand */
    printf("copies: recover legs started %u, rows naming a record %u\n", tot.recoverStarts, tot.recorded);
    if (Older && tot.recoverStarts > 6UL * N * (N - 1) * (N - 1)) {
      printf("older copies started %u recover legs at %u seats: FAIL\n", tot.recoverStarts, N);
      exitCode = 1;
    }
    /* and a reply for what its sender has not heard, not for each copy:
     * unbudgeted, the replies outnumber all that is said */
    if ((Copies || Older) && tot.replyEcho + tot.replyReady > totSaid) {
      printf("%u copies of every datagram drew %u replies for %lu messages said: FAIL\n",
             Copies, tot.replyEcho + tot.replyReady, totSaid);
      exitCode = 1;
    }
    if ((Byz & 128) && (!attr[BzSeat].authBad || byzIn)) {
      printf("seat %u's every proof fails: %u refused, in %u subsets after the first: FAIL\n",
             BzSeat, attr[BzSeat].authBad, byzIn);
      exitCode = 1;
    }
    if ((Byz & 6144) && !attr[BzSeat].authBad) {
      printf("seat %u's proofs fail on a row's later copies or on its data parts and descriptions: none refused, FAIL\n", BzSeat);
      exitCode = 1;
    }
    /* -b 4096: every description it says carries a proof that fails, and
     * a description is held only past its proof */
    if (Byz & 4096) {
      unsigned int held;

      for (held = 0, i = 0; i < N; ++i)
        if (ctr[i])
          held += ctr[i]->w.bzDesc;
      if (held) {
        printf("seat %u's descriptions, every proof failing, held %u times: FAIL\n", BzSeat, held);
        exitCode = 1;
      }
    }
    /* -b 524288: an older sign part refused at its signer's high water */
    if (Byz & 524288) {
      printf("-b 524288: INITIALs sent as an older sign part %u, refused below the signer's high water %u\n",
             wtot.byzOld, tot.offsetReplay);
      if (!wtot.byzOld || !tot.offsetReplay) {
        printf("-b 524288: %s: the arm did not run, FAIL\n",
               !wtot.byzOld ? "no INITIAL sent as an older sign part" : "none refused at its signer's high water");
        exitCode = 1;
      } else if (tot.offsetReplay > wtot.byzOld) {
        printf("-b 524288: more refused below a signer's high water than it sent: FAIL\n");
        exitCode = 1;
      }
    }
    if ((Byz & 65536) && !wtot.legReplaced) {
      printf("-b 65536: no sign part on a recover leg under its (initial, v) replaced one held under another apex (X %d): the arm did not run\n", (int)RelX - 1);
      exitCode = 1;
    }
    /* -b 1048576: a data part beside its noop or rotation asked of a
     * record that holds that member with none */
    if (Byz & 1048576) {
      printf("-b 1048576: data parts asked of a record holding their member with none: %u\n", wtot.recDataNone);
      if (!wtot.recDataNone) {
        printf("-b 1048576: none reached a record: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    /* -b 512 with scenes and -q: seat N-1's position live, a recover leg
     * fed its INITIAL under the value a bit off beside the held unit and
     * the description, then the unit's copy meets it there; without -q
     * that position a record, the INITIAL refused at it, the record
     * holding another value for X */
    if ((Byz & 512) && NScenes && CutAgr) {
      printf("-b 512: a unit's copies at a recover leg fed its INITIAL under another value: %u\n", wtot.legUnderOther);
      if (!wtot.legUnderOther) {
        printf("-b 512: no copy met such a leg: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    if ((Byz & 512) && NScenes && !CutAgr) {
      printf("-b 512: recover legs' INITIALs refused at a record holding another value for their X: %u\n", wtot.recValOther);
      if (!wtot.recValOther) {
        printf("-b 512: none reached such a record: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    /* -b 65536 with scenes: the fold's search of the exchange store meets
     * the noop first; with -O b:s, the reports' search, the Byzantine
     * seat's leaf below the others' */
    if (Byz & 65536) {
      printf("-b 65536: searches past a part under another apex: the fold's %u, the reports' %u\n",
             wtot.searchOther[0], wtot.searchOther[1]);
      if (NScenes && !wtot.searchOther[BzPick ? 1 : 0]) {
        printf("-b 65536: the %s search never met the noop: the arm did not run, FAIL\n", BzPick ? "reports'" : "fold's");
        exitCode = 1;
      }
    }
    /* -b 65536 with -O E: the scenes hold the member its noop is of */
    for (i = 0; (Byz & 65536) && i < NScenes; ++i)
      if (Scenes[i].x != AC_SEATS && Scenes[i].x + 1 != RelX) {
        printf("-b 65536: a scene holds member %u's parts, the noop is member %d's: the arm did not run, FAIL\n",
               Scenes[i].x, (int)RelX - 1);
        exitCode = 1;
        break;
      }
    if ((Byz & 2048) && LapseAt && !(wtot.unprovedAt & 8)) {
      /* its recover legs toward seats 0 and 1, its parts of the member
       * withheld there, run to their count with the member kept short:
       * its INITIAL again is a later copy, refused where a proved one
       * would start the leg again */
      printf("-b 2048 with -o: no recover leg's INITIAL again at its count toward a member kept met unproved: the arm did not run\n");
      exitCode = 1;
    }
    if ((Byz & 32768) && (wtot.unprovedAt & 7) != 7) {
      /* a returner holds the first leg's description off its proved
       * copy, and each other leg of seat BzSeat's to it is whole with
       * its BESIDE unfed: its INITIAL, unit and description come again
       * unproved, each refused where a proved one would feed BESIDE */
      printf("-b 32768: a recover leg whole past its sender's description held met unproved at sites %u of 7"
             " (1 its INITIAL, 2 its unit, 4 its description): the arm did not run\n", wtot.unprovedAt & 7);
      exitCode = 1;
    }
    printf("leg rows with no instance here %u  rows to a stopped ACS seat %u"
           "  rows held under a name not yet minted %u (re-sent %u, not held, the window full of the sender's %u, read at the launch %u, at most %u in one call)  positions launched on another seat's rows %u\n",
           tot.noInstance, tot.stopped, tot.future, tot.aheadDup, tot.aheadFull, tot.replayed, tot.replayMost, tot.launchOnRows);
    pthread_mutex_lock(&FoldMu);
    frozeAt = FrozeAt;
    rejoinMs = RejoinMs;
    rejoined = Rejoined;
    thawed = Thawed;
    pthread_mutex_unlock(&FoldMu);
    if (Freeze && rejoined)
      printf("seat %u, frozen at %u positions folded, was within one position of every other seat %lu ms after its thaw\n",
             N - 1, frozeAt, rejoinMs);
    printf("own value broadcasts started alone, a bracha87Fig1, an abandon on with the position unfolded: %u; at a launch held, the folded position's machines gone: %u\n", tot.repeated, tot.heldRepeated);
    printf("retention: rows naming a retained position %u  recover legs started %u  records held at the stop %u (%lu bytes; the most at once at one seat %lu)  let go %u\n",
           tot.recorded, tot.recoverStarts, tot.retained, tot.retainedBytes, tot.retainedMost, tot.released);
    printf("recovery: recover descriptions refused %u  positions folded on T of them alike %u, %u of them at seat %u\n"
           "kept past the live window: positions %u, members %u, of them reported with the message %u, unreported %u;"
           " parts placed %u, at most %u ticks after their position left the window\n",
           tot.rcvRefused, tot.recovered, recoveredLast, N - 1,
           tot.kept, tot.keptMembers, tot.keptPassed, tot.keptNow, tot.placed, tot.placedAfter);
    printf("attribution, by the sender a message's HMAC verified or the signer, summed over the seats, the window ticks the newest:\n");
    for (i = 0; i < N; ++i)
      printf("  seat %u: rows live %u recorded %u held %u (full %u) re-sent %u  swept to it %u  in held already %u  replied to it %u  round trips %u (least at most %lu ms, most %lu ms)  no instance %u stopped %u lost %u"
             "  malformed %u notInitiator %u initOther %u parts refused %u (unchecked %u)  signer faults %u"
             "  last live t=%u record t=%u held t=%u\n",
             i, attr[i].live, attr[i].recorded, attr[i].held, attr[i].heldFull, attr[i].resent, attr[i].swept, dupIn[i],
             attr[i].replied, attr[i].rtts, attr[i].rttLeast / 1000, attr[i].rttMost / 1000, attr[i].noInstance, attr[i].stopped, attr[i].loss, attr[i].malformed, attr[i].notInitiator, attr[i].initOther,
             attr[i].unitBad[AC_UNIT_LEN] + attr[i].unitBad[AC_UNIT_SIG] + attr[i].unitBad[AC_UNIT_SSS] + attr[i].unitBad[AC_UNIT_RSEC],
             attr[i].partOther,
             attr[i].secondApex + attr[i].signReplaced + attr[i].slotReused + attr[i].offsetReplay,
             attr[i].liveTick, attr[i].recordTick, attr[i].heldTick);
    printf("unit refused: len %u sig %u sss %u rsec %u mem %u  unchecked %u  secondApex %u  sign part replaced %u  slot agreed otherwise %u  offset below %u (past a signature %u)  assembly unallocated %u\n",
           tot.unitBad[AC_UNIT_LEN], tot.unitBad[AC_UNIT_SIG],
           tot.unitBad[AC_UNIT_SSS], tot.unitBad[AC_UNIT_RSEC], tot.unitBad[AC_UNIT_MEM], tot.partOther, tot.secondApex, tot.signReplaced,
           tot.slotReused, tot.offsetReplay, tot.hwLate, tot.asmAlloc);
    printf("malformed %u  notInitiator %u  loss %u (units %u)  qDrop %u  held rows refused by memory %u  rows refused by memory %u  own steps waiting on memory %u  cut %u (units %u)  censored %u  own INITIALs held to the fold %u  proposals past the bound %u\n",
           tot.malformed, tot.notInitiator, tot.loss, tot.lossUnit, tot.qDrop, tot.aheadMem, tot.rowMem, tot.ownMem,
           wtot.cut, wtot.cutUnit, wtot.censored, wtot.held, tot.proposeLong);
    printf("physics: decodes that used parity %u"
           "  sends refused %u  passes past their tick %u  a tick late by at most %lu ms  decided at round %u at the latest"
           "  the longest agreement %u ticks of the abandon's %u, agreements abandoned without a subset %u"
           "  exchange legs owing nothing more %u, their making to it at most %lu ms, %lu ms on the mean"
           "  agreements owing no re-send %u, their launch to it at most %lu ms, %lu ms on the mean\n",
           igrDcd, tot.sendRefused, tot.passLong, tot.overUs / 1000, roundMost,
           tot.subsetMost, P.abandon, tot.noSubset,
           tot.legCycs, tot.legCycMost / 1000, tot.legCycs ? tot.legCycSum / tot.legCycs / 1000 : 0,
           tot.agreeCycs, tot.agreeCycMost / 1000, tot.agreeCycs ? tot.agreeCycSum / tot.agreeCycs / 1000 : 0);
    /* a tick is the feedback of what a unit rides beside: none of it is
     * said to a seat again until a tick past its last saying there, loss
     * or none, whatever the round trips, and a leg's row until a tick
     * past its position's launch.  An agreement's rows go at the base
     * tick */
    printf("units re-sent under a tick from their last saying, and legs' rows from their position's launch: %u: %s\n",
           tot.sweepAge[0], tot.sweepAge[0] ? "FAIL" : "ok");
    if (tot.sweepAge[0])
      exitCode = 1;
    /* and each cadence held by the test's own marks, not the seat's:
     * behind a backlog a stamp taken early brings the next sweep early */
    printf("sweeps sooner than their cadence: agreements' %u, legs' %u, units' since they left %u: %s\n", wtot.sweptSoon[0],
           wtot.sweptSoon[1], wtot.sweptSoon[2], wtot.sweptSoon[0] || wtot.sweptSoon[1] || wtot.sweptSoon[2] ? "FAIL" : "ok");
    if (wtot.sweptSoon[0] || wtot.sweptSoon[1] || wtot.sweptSoon[2])
      exitCode = 1;
    /* a sweep says again only for want of a word, and that says nothing
     * while the message is still leaving, loss or none */
    {
      unsigned int over;
      unsigned int j;

      for (over = j = 0; j < 16; ++j)
        over += wtot.sweptAgain[j >> 2][j & 3];
      printf("sweeps' messages said again with the last copy still leaving: %u", over);
      for (j = 0; j < 16; ++j)
        if (wtot.sweptAgain[j >> 2][j & 3])
          printf(" (class %u kind %u: %u)", j >> 2, j & 3, wtot.sweptAgain[j >> 2][j & 3]);
      printf(": %s\n", over ? "FAIL" : "ok");
      if (over)
        exitCode = 1;
      printf("ticks that found a framer empty, and no position counting a message in it: %u\n", wtot.drained);
    }
    /* a sizing's deployment, its -S declared, with nothing lost, nothing
     * disturbed and no jitter past the declared path: a sweep comes no
     * sooner than the word that would retire what it repeats could have
     * come back, so every sweep finds nothing to send (ABAP's README,
     * BPR) but the turns its completing step fires */
    if (sized && Exec && !ExecJitter && !Shaken && !DropPct) {
      unsigned long sw;

      for (sw = 0, i = 0; i < N; ++i)
        sw += attr[i].swept - attr[i].sweptTurn;
      /* and the units a sweep passed over though their cadence had gone
       * by: still leaving, or owed a seat past them */
      sw += (unsigned long)tot.unitLate + tot.unitPast;
      printf("with nothing lost, rows a sweep said again: %lu (units late in leaving %u, not said a seat past them %u): %s\n", sw,
             tot.unitLate, tot.unitPast, sw ? "FAIL" : "ok");
      if (sw)
        exitCode = 1;
    }
    {
      unsigned int mu;
      unsigned long du;

      /* the instruments are the integration's: the framer's decode
       * reaches its counters, the ACS seat's entry reaches the
       * chain report.  Under a declared loss that gives a sign part,
       * sent at every position, parity to use, some decode used it;
       * with a laggard held past patience or a dead seat, some report
       * entered 0 for it.  What the agreement does past patience is its
       * own library's test. */
      acTestPace(S, &Knobs, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_SIGN), UnitFixed, &mu, &du);
      if (DropPct && mu && !BurstLen && !igrDcd) {
        printf("loss declared and no decode used parity: the detector is blind, FAIL\n");
        exitCode = 1;
      }
      /* in bursts the loss takes whole trains, which the parity has no
       * margin for and BPR pays for across ticks: an eviction's loss
       * notification, or a decode's parity, reached the counters */
      if (BurstLen && !tot.loss && !igrDcd) {
        printf("loss declared in bursts and no train was evicted and no decode used parity: the detector is blind, FAIL\n");
        exitCode = 1;
      }
      /* -L :n: every seat's ingress table n entries, so the others'
       * churn evicts a train in flight: the framer's notification
       * reached the counters, a unit's among them, each charged to the
       * seat that sent it */
      if (IgrTable) {
        unsigned int lossBy;

        for (lossBy = 0, i = 0; i < N; ++i)
          lossBy += attr[i].loss;
        /* and under -b 131072 a train lost that is no unit's: the
         * padded echo's, a row of two shards */
        if (!tot.loss || !tot.lossUnit || lossBy != tot.loss || ((Byz & 131072) && tot.loss == tot.lossUnit)) {
          printf("-L :%u: trains in flight evicted %u, units %u, rows %u, charged to their senders %u: FAIL\n",
                 IgrTable, tot.loss, tot.lossUnit, tot.loss - tot.lossUnit, lossBy);
          exitCode = 1;
        }
      }
      /* -z l: a value lost once and re-sent at its hold is within
       * step 2's patience, which covers a re-send: no report may enter 0
       * for that honest seat, and some seat accepted its value late, past
       * the (n - t)th decision of 1, or the scene never ran */
      if (LoseOnce) {
        unsigned int lates;

        for (lates = 0, i = 0; i < N - 1; ++i)
          if (ctr[i] || got[i])
            lates += ctr[i] ? ctr[i]->sc[N - 1].lates : got[i]->sc[N - 1].lates;
        printf("seat %u's value lost once at %u sends, accepted late %u times: %u reports entered 0 for it: %s\n",
               N - 1, wtot.lost, lates, lagZero, lagZero ? "written off, FAIL"
               : !wtot.lost || !lates ? "the scene did not run, FAIL" : "ok");
        if (!wtot.lost || !lates || lagZero)
          exitCode = 1;
      }
      if ((Lag > Patience || Dead) && !lagZero) {
        printf("seat %u held past patience and no report entered 0 for it: the detector is blind, FAIL\n", N - 1);
        exitCode = 1;
      }
      /* a payload agreed that its seat did not give when asked is a
       * proposal the seat queued; the laggard, held past patience on
       * every new proposal, delivers only by presenting again what a
       * subset left out, on the same bytes given, and lets every other
       * one go, the next given in its place */
      if (wtot.notGiven) {
        printf("%u payloads agreed that their seat did not give when asked: a queue, FAIL\n", wtot.notGiven);
        exitCode = 1;
      }
      if (wtot.hwEarly || wtot.hwMissing || wtot.hwPos || wtot.hwMoved || wtot.hwSplit || wtot.hwStale) {
        printf("signer high water off SUBSET inclusion at a fold: set with no membership %u, unset with one %u,"
               " at another position %u, moved for a non-member %u, unlike another seat's %u,"
               " a member at or below it %u, FAIL\n",
               wtot.hwEarly, wtot.hwMissing, wtot.hwPos, wtot.hwMoved, wtot.hwSplit, wtot.hwStale);
        exitCode = 1;
      }
      if (Lag > Patience && Count >= 8 && ctr[N - 1]
       && (!ctr[N - 1]->w.agreed || !ctr[N - 1]->c.again || !ctr[N - 1]->w.skipped)) {
        printf("seat %u held past patience: %u blobs agreed, %u presented again, %u let go; each should be some: FAIL\n",
               N - 1, ctr[N - 1]->w.agreed, ctr[N - 1]->c.again, ctr[N - 1]->w.skipped);
        exitCode = 1;
      }
      /* the split, held past patience, keeps one agreement's first
       * phase from deciding (the head comment: at -P 1 every run stops
       * at the ceiling), so some seat's decision in it fell past round
       * 3; a group of N - t, k at t or below or at N - t or above, is a
       * sample of its own that decides in the first phase */
      if (SplitK && SplitM > Patience && SplitK > MaxByz && N - SplitK > MaxByz && roundMost <= 3) {
        printf("a split agreement and every decision at round 3: the detector is blind, FAIL\n");
        exitCode = 1;
      }
      /* the idle seat proposes nothing, so its positions after the
       * first launch on the others' rows, but for one presenting again
       * a rotation a subset left out, and the counter says so: some,
       * and never more than the positions after the first; the others
       * say they have a blob inside their chain callback, ahead of the
       * same pass's launch, so with nothing lost none of theirs does */
      if (Idle && Count > 1 && (!idleRows || idleRows > Count - 1)) {
        printf("seat %u proposed nothing and launched %u positions on the others' rows of %u after its first: FAIL\n",
               N - 1, idleRows, Count - 1);
        exitCode = 1;
      }
      /* under -E the seats that never call propose nothing past their
       * count and launch on the callers' rows; under -Z the paused seats
       * propose nothing for the pause */
      /* -Z: the chain idled at a folded head inside the run, so some paused
       * seat proposed again past the pause */
      if (PauseLen && !PauseAfter) {
        printf("-Z: no seat proposed past the pause%s: it fell past the chain, the arm did not run, FAIL\n",
               PauseAtPos && !PauseSeen ? ", its position never folded" : "");
        exitCode = 1;
      }
      /* -Z's second: the chain idle, nothing said but what the seats owe
       * one that has not named its newest position, and that one is there
       * before any of them proposes */
      if (Pause2Len) {
        unsigned long at;
        unsigned int lastLeft;

        at = Pause2At <= Slots ? FoldMs[(N - 1) * Slots + Pause2At - 1] : 0;
        for (lastLeft = 0, i = 0; Pause2At <= Slots && i < N - 1; ++i)
          if (BackMs && LeftMs[i * Slots + Pause2At - 1] && LeftMs[i * Slots + Pause2At - 1] - StartMs <= BackMs - StartMs)
            ++lastLeft;
        printf("-Z f%u:%u: %u of %u seats had let go of position %u at seat %u's return at %lu ms, it folded it at %lu ms,"
               " the first proposal past the pause at %lu ms\n", Pause2At, Pause2Len, lastLeft, N - 1, Pause2At, N - 1,
               BackMs ? BackMs - StartMs : 0, at ? at - StartMs : 0, Pause2Ms ? Pause2Ms - StartMs : 0);
        /* with no cut, every seat let the position go inside the pause:
         * the chain idled with nothing live */
        for (i = 0; !Cut && i < N; ++i)
          if (!(Byz && i == BzSeat) && (Pause2At > Slots || !Pause2Ms || !LeftMs[i * Slots + Pause2At - 1]
           || LeftMs[i * Slots + Pause2At - 1] - StartMs >= Pause2Ms - StartMs)) {
            printf("-Z f%u: seat %u had not let go of that position inside the pause: the arm did not run, FAIL\n", Pause2At, i);
            exitCode = 1;
          }
        if (Cut && (lastLeft < N - 1 || !Pause2Ms || BackMs - StartMs >= Pause2Ms - StartMs)) {
          printf("-Z f%u: the return not inside the pause, past every live window: the arm did not run, FAIL\n", Pause2At);
          exitCode = 1;
        } else if (PlayBack && PlayedBack < Threshold) {
          printf("-O J: %u descriptions played back of the %u: the arm did not run, FAIL\n", PlayedBack, Threshold);
          exitCode = 1;
        } else if (PlayBack && (Pause2At >= Slots || !FoldMs[(N - 1) * Slots + Pause2At]
                                || FoldMs[(N - 1) * Slots + Pause2At] - StartMs >= Pause2Ms - StartMs)) {
          printf("-O J: no position past the newest launched on them and folded inside the pause: the arm did not run, FAIL\n");
          exitCode = 1;
        } else if ((Byz & 4194304) && !ByzJunk) {
          printf("-b 4194304: no description said under the name nobody mints: the arm did not run, FAIL\n");
          exitCode = 1;
        /* but where the position carries a rotation, presented again as
         * one left out of a subset it was behind for is */
        } else if (Cut && Pause2At + PlayBack < Slots && got[N - 1] && !got[N - 1]->ir[Pause2At + PlayBack].rot
         && FoldMs[(N - 1) * Slots + Pause2At + PlayBack]
         && FoldMs[(N - 1) * Slots + Pause2At + PlayBack] - StartMs < Pause2Ms - StartMs) {
          printf("position %u, past the newest%s, folded at %lu ms, inside the pause: FAIL\n", Pause2At + PlayBack + 1,
                 PlayBack ? " and the one the recording costs" : "",
                 FoldMs[(N - 1) * Slots + Pause2At + PlayBack] - StartMs);
          exitCode = 1;
        } else if (SayFalse) {
          if (wtot.saidAgain || (wtot.saidFalse && at && at - StartMs < Pause2Ms - StartMs)) {
            printf("-O Y: seat %u moved on, %u of its launches on descriptions whose proofs fail: FAIL\n", N - 1, wtot.saidAgain);
            exitCode = 1;
          } else if (!wtot.saidFalse) {
            printf("-O Y: no description refused its proof where T seats' were held: the arm did not run, FAIL\n");
            exitCode = 1;
          }
        } else if (Cut && (!at || at - StartMs >= Pause2Ms - StartMs)) {
          printf("seat %u returned to an idle chain and was not at its newest position when the pause ended: FAIL\n", N - 1);
          exitCode = 1;
        }
      }
      if (lossless && otherRows && !StopAt && !PauseLen) {
        printf("%u positions launched on another seat's rows at seats that propose at every fold: FAIL\n", otherRows);
        exitCode = 1;
      }
      /* the harness's ground truth, never a seat's: seat N-1 folded, after
       * its return, a position every other correct seat had let go of the
       * machines of before it, so no row of it was live to carry seat N-1
       * and it folded on what the ring held.  One it folded before a cut
       * that began past the go (-y) is not behind */
      behind = 0;
      for (k = 0; BackMs && k < Slots; ++k) {
        if (!FoldMs[(N - 1) * Slots + k] || FoldMs[(N - 1) * Slots + k] - StartMs < BackMs - StartMs)
          continue;
        for (i = 0; i < N - 1 && ((Byz && i == BzSeat)
         || (LeftMs[i * Slots + k] && LeftMs[i * Slots + k] - StartMs <= BackMs - StartMs)); ++i)
          ;
        if (i == N - 1)
          behind = 1;
      }
      /* -O c with a cut: the caller's clock wrapped across seat N-1's
       * return, between its cut's end and its last fold */
      if (ClockSet && Cut && !CutAll) {
        unsigned long wrapMs;
        unsigned long backMs;
        unsigned long lastMs;

        /* each a difference from the start */
        wrapMs = ClockTicks ? ClockAt * TickMs : ClockAt * 1000UL;
        pthread_mutex_lock(&FoldMu);
        backMs = BackMs ? BackMs - ClockT0Ms : 0;
        for (lastMs = 0, k = 0; k < Slots; ++k)
          if (FoldMs[(N - 1) * Slots + k] && FoldMs[(N - 1) * Slots + k] - ClockT0Ms > lastMs)
            lastMs = FoldMs[(N - 1) * Slots + k] - ClockT0Ms;
        if (!BackMs || wrapMs < backMs || wrapMs > lastMs) {
          printf("-O c: the clock wrapped %lu ms after the start, not across seat %u's return (%lu ms to its last fold %lu ms):"
                 " the arm did not run, FAIL\n", wrapMs, N - 1, backMs, lastMs);
          exitCode = 1;
        } else
          printf("-O c: the clock wrapped %lu ms after the start, across seat %u's return (%lu ms to its last fold %lu ms): ok\n",
                 wrapMs, N - 1, backMs, lastMs);
        pthread_mutex_unlock(&FoldMu);
      }
      /* -X past -x: the seat healed on ingress first completed a position
       * on the others' re-sends alone, its egress still cut; with -Z twice
       * the others have let every position go and re-send nothing */
      if (Cut && !CutAll && !Dead && CutEgr > Cut && !Pause2Len && (!ctr[N - 1] || !ctr[N - 1]->w.foldEgrCut)) {
        printf("seat %u folded nothing between its ingress's healing and its egress's: the arm did not run, FAIL\n", N - 1);
        exitCode = 1;
      } else if (Cut && !CutAll && !Dead && CutEgr > Cut && !Pause2Len)
        printf("seat %u folded %u positions with its ingress healed and its egress cut: ok\n", N - 1, ctr[N - 1]->w.foldEgrCut);
      /* -x rK: the first record still held everywhere at the cut's end,
       * and one let go while seat N-1 caught up */
      if (CutRecs && (!ctr[N - 1] || !ctr[N - 1]->w.cutRecHeld)) {
        printf("-x r%u: at seat %u's cut's end some other seat had let a record go, its first not held: the arm did not"
               " run, FAIL\n", CutRecs, N - 1);
        exitCode = 1;
      } else if (CutRecs && !ctr[N - 1]->w.wrapCatch) {
        printf("-x r%u: no record let go at another seat while seat %u was behind it: the arm did not run, FAIL\n",
               CutRecs, N - 1);
        exitCode = 1;
      } else if (CutRecs)
        printf("-x r%u: the cut ended with every other seat holding its first record, and a record was let go while seat"
               " %u caught up: ok\n", CutRecs, N - 1);
      if (CutUnitRec && CutUnit == ~0u) {
        printf("-U r: seat %u let no position go to the retention, so its cut never ended: the arm did not run, FAIL\n",
               N - 1);
        exitCode = 1;
      }
      /* -y pP: P in flight at every seat when the cut began */
      if (CutAtPos) {
        pthread_mutex_lock(&FoldMu);
        if (CutFrom == ~0u) {
          printf("-y p%u: seat %u sent no INITIAL of its own under position %u: the arm did not run, FAIL\n", CutAtPos, N - 1,
                 CutAtPos);
          exitCode = 1;
        } else {
          for (i = 0; i < N && FoldMs[i * Slots + CutAtPos - 1]
               && FoldMs[i * Slots + CutAtPos - 1] - StartMs >= CutFromMs - StartMs; ++i)
            ;
          if (i < N) {
            printf("-y p%u: seat %u folded position %u %s: not in flight, FAIL\n", CutAtPos, i, CutAtPos,
                   FoldMs[i * Slots + CutAtPos - 1] ? "before the cut began" : "never");
            exitCode = 1;
          } else if (CutAll) {
            for (i = 0; i < N && ctr[i] && ctr[i]->w.cutIn; ++i)
              ;
            if (i < N) {
              printf("-y p%u -Y: seat %u's ingress never went dark: the arm did not run, FAIL\n", CutAtPos, i);
              exitCode = 1;
            } else
              printf("-y p%u -Y: the cut began at seat %u's tick %u, position %u in flight at every seat, every seat dark:"
                     " ok\n", CutAtPos, N - 1, CutFrom, CutAtPos);
          } else
            printf("-y p%u: the cut began at tick %u, position %u in flight at every seat: ok\n", CutAtPos, CutFrom,
                   CutAtPos);
        }
        pthread_mutex_unlock(&FoldMu);
      }
      /* :l, the cut's own path: it ended while every position seat N-1
       * had not folded was live at another seat, so the live machines'
       * re-sends carried it back and no recover leg started */
      if (CutLive && (behind || tot.recoverStarts)) {
        printf("seat %u's cut was to end inside the others' live windows, and it folded %s, %u recover legs started:"
               " the arm did not run, FAIL\n", N - 1, behind ? "a position on records" : "every position live",
               tot.recoverStarts);
        exitCode = 1;
      }
      if (CutPast && !behind) {
        printf("seat %u's cut ended with the others ended short of letting go of a position it had not folded: the arm did not run, FAIL\n", N - 1);
        exitCode = 1;
      }
      /* a freeze thaws when the others have folded its positions past
       * the ones it had, or the whole chain: a chain that ended before
       * they were past the live window is the arm not run, no verdict */
      if (Freeze && !Partitioned && !thawed) {
        printf("seat %u was never frozen or never thawed: the arm did not run, FAIL\n", N - 1);
        exitCode = 1;
      }
      if (Freeze && !Partitioned && thawed && !behind) {
        printf("seat %u was frozen at %u positions folded, and folded no link of the chain of %u past the others' abandon: the arm did not run, FAIL\n",
               N - 1, frozeAt, Count);
        exitCode = 1;
      }
      if (((Cut && !CutAll && !Dead && !Partitioned) || (Freeze && !Partitioned)) && behind && !tot.recoverStarts) {
        printf("seat %u cut with the chain past the live window and no recover leg started: the detector is blind, FAIL\n", N - 1);
        exitCode = 1;
      }
      /* the attribution reached the counters: the cut seat's rows named
       * records too, past the live positions whose recover legs they may
       * have started first.  Nothing is
       * asserted of the other seats: under unbounded latency any of
       * them may lag another by the live window, and up to t of them
       * may do anything.  Under a dealt fault every part refused at a
       * gate is the dealer's: the gates are cryptoMule's, and no honest
       * part fails one */
      /* and its positions the others had let go of the machines of it
       * DISCOVERed, T descriptions alike beside the recover legs their
       * records sent it: the recovery reached its counter */
      if (CutAgr && !recoveredLast) {
        printf("seat %u heard no agreement for %u ticks and DISCOVERed no position: FAIL\n", N - 1, CutAgr);
        exitCode = 1;
      }
      if (((Cut && !CutAll && !Dead && !Partitioned) || (Freeze && !Partitioned)) && behind
       && !recoveredLast) {
        printf("seat %u was cut or frozen past the live window and DISCOVERed no position: FAIL\n", N - 1);
        exitCode = 1;
      }
      if (((Cut && !CutAll && !Dead && !Partitioned) || (Freeze && !Partitioned)) && behind
       && !attr[N - 1].recorded) {
        printf("seat %u was cut or frozen past the live window and the counters attribute it no row naming a record: FAIL\n",
               N - 1);
        exitCode = 1;
      }
      for (i = 0; i < N - 1; ++i)
        if (Fault && attr[i].unitBad[AC_UNIT_LEN] + attr[i].unitBad[AC_UNIT_SIG] + attr[i].unitBad[AC_UNIT_SSS] + attr[i].unitBad[AC_UNIT_RSEC]) {
          printf("seat %u dealt no fault and %u of its parts were refused: FAIL\n", i,
                 attr[i].unitBad[AC_UNIT_LEN] + attr[i].unitBad[AC_UNIT_SIG] + attr[i].unitBad[AC_UNIT_SSS] + attr[i].unitBad[AC_UNIT_RSEC]);
          exitCode = 1;
        }
      /* the Byzantine row sender: what it sends costs what the head
       * comment says and moves nothing.  Saying HOLDING of nothing, it
       * is re-sent what it is owed at every tick, which its row counts;
       * its agreement rows under random names are held at the others,
       * the abandon's count of each shape and one more, the rest not held,
       * which the chain shows once it has run past that;
       * its own INITIAL under the genesis is, while position 1 is live,
       * an INITIAL under another value, and once position 1 is a
       * record, a row naming a record it has folded past, which its row
       * counts and which is owed nothing, its agreement rows having
       * shown it at live positions; and nobody holding its INITIAL its
       * value is in no subset after the first at any honest seat.  The
       * sweeps' rows to it under bit 1, its subsets and the re-sends it
       * saw are readings, not judged: every seat's row counts the
       * sweeps' rows to it, so a judge of them would be one of the
       * honest seats' timing, and its INITIAL is its own and may be
       * late like any seat's.  Every count is in its row of the table,
       * summed over the seats that counted it */
      if ((Byz & 1336959) && !wtot.byz) {
        printf("seat %u rewrote no tag or part: the arm did not fire, FAIL\n", BzSeat);
        exitCode = 1;
      }
      if (Accomplice) {
        printf("seat %u, the dealer's accomplice, withheld %u exchange parts from every seat but 0%s\n",
               N - 2, wtot.withheld, wtot.withheld ? "" : ": the arm did not fire, FAIL");
        if (!wtot.withheld)
          exitCode = 1;
      }
      if (Byz)
        printf("seat %u rewrote %u tags and parts; %u re-sends reached it, %u sweeps' rows were sent it; in %u subsets of %u after the first at the honest seats; %u of its parts refused\n",
               BzSeat, wtot.byz, byzDup, attr[BzSeat].swept, byzIn, (N - 1) * (Count - 1),
               attr[BzSeat].unitBad[AC_UNIT_LEN] + attr[BzSeat].unitBad[AC_UNIT_SIG] + attr[BzSeat].unitBad[AC_UNIT_SSS] + attr[BzSeat].unitBad[AC_UNIT_RSEC]);
      /* bit 1: the honest seats re-send it what it is owed, so a leg's
       * reply owed it is still owed when that leg stops at its count,
       * and the egress passes it over: counted (acTest.h replySkipped) */
      /* shown, not judged: whether a reply is still owed when its leg
       * reaches its count is order (acTest.h replySkipped) */
      if (Byz & 1)
        printf("leg replies owed and passed over, their legs at their count: %u (shown, not judged: order)\n",
               wtot.replySkipped);
      /* bit 2097152: every record named, and of the recover legs each
       * name starts only the newest's still carry their units, the older
       * ones this seat's own unit alone */
      if (Byz & 2097152) {
        unsigned long b;
        unsigned long m;

        for (b = m = 0, i = 0; i < N; ++i)
          if (i != BzSeat && (ctr[i] || got[i])) {
            b += ctr[i] ? ctr[i]->sc[BzSeat].sentBytes : got[i]->sc[BzSeat].sentBytes;
            if ((ctr[i] ? ctr[i]->sc[BzSeat].sentTickMost : got[i]->sc[BzSeat].sentTickMost) > m)
              m = ctr[i] ? ctr[i]->sc[BzSeat].sentTickMost : got[i]->sc[BzSeat].sentTickMost;
          }
        printf("-b 2097152: recover legs started %u, units of them not said %u; sent it %lu bytes, at most %lu from one seat in a tick\n",
               tot.recoverStarts, tot.legPast, b, m);
        if (!tot.recoverStarts || !tot.legPast) {
          printf("-b 2097152: no record named before a later one: the arm did not run, FAIL\n");
          exitCode = 1;
        }
        if (!wtot.pastFirst || wtot.pastFirst >= tot.legPast) {
          printf("-b 2097152: of those units %u never said before: not both the first sending and the sweep stopped, the arm did not run, FAIL\n",
                 wtot.pastFirst);
          exitCode = 1;
        }
        printf("-b 2097152: units of the sayer's own value said again past the returner's word %u\n", wtot.ownPast);
        if (!wtot.ownPast) {
          printf("-b 2097152: no seat re-sent the unit of its own value to a returner past it: FAIL\n");
          exitCode = 1;
        }
      }
      if ((Byz & 2) && Count > 2 && (!attr[BzSeat].held || !attr[BzSeat].heldFull)) {
        printf("seat %u named its agreement rows at random and the counters attribute it %u rows held and %u not held: FAIL\n",
               BzSeat, attr[BzSeat].held, attr[BzSeat].heldFull);
        exitCode = 1;
      }
      /* every seat correct and the chain shorter than the abandon: no
       * sender has names enough to fill a shape, whatever window the
       * refused memory holds a seat to */
      if (Refuse && Count + 2 <= Abandon && tot.aheadFull) {
        printf("%u rows of positions ahead not held, every sender correct and the chain shorter than the abandon: FAIL\n", tot.aheadFull);
        exitCode = 1;
      }
      if ((Byz & 4) && tot.retainedMost && (!attr[BzSeat].initOther || !attr[BzSeat].resent || byzIn)) {
        printf("seat %u named position 1 in its INITIAL and the counters attribute it %u under another value, %u refused unread, in %u subsets after the first: FAIL\n",
               BzSeat, attr[BzSeat].initOther, attr[BzSeat].resent, byzIn);
        exitCode = 1;
      }
      /* hostile bytes under its own key: every part so sent refused at
       * a gate and counted to it, and no honest seat's part refused */
      if ((Byz & 270392) && !(attr[BzSeat].unitBad[AC_UNIT_LEN] + attr[BzSeat].unitBad[AC_UNIT_SIG]
                          + attr[BzSeat].unitBad[AC_UNIT_SSS] + attr[BzSeat].unitBad[AC_UNIT_RSEC])) {
        printf("seat %u sent hostile parts and none was refused: the gates are blind, FAIL\n", BzSeat);
        exitCode = 1;
      }
      /* -b 8: half its sign parts with the signature's count byte off,
       * refused by the structure before any value is computed; the
       * signature half alone would pass the sum above */
      if ((Byz & 8) && !wtot.sigShape) {
        printf("seat %u sent sign parts whose signature is no structure and none was refused by it: FAIL\n", BzSeat);
        exitCode = 1;
      }
      /* -b 8192: its data parts in a sign part's place refused where
       * none rides beside, and a second ahead of the sign part unlike
       * the first, each counted under it (a shard ahead alone is every
       * seat's, honest ones' too, so it names no sender) */
      if ((Byz & 8192) && (!attr[BzSeat].unitBad[AC_UNIT_LEN] || !attr[BzSeat].shardOther)) {
        printf("seat %u's data parts in a sign part's place: %u refused as none beside, %u a second ahead unlike the first: FAIL\n",
               BzSeat, attr[BzSeat].unitBad[AC_UNIT_LEN], attr[BzSeat].shardOther);
        exitCode = 1;
      }
      if ((Byz & 256) && (!attr[BzSeat].malformed || !attr[BzSeat].notInitiator)) {
        printf("seat %u sent tags of shapes no correct seat sends and the counters attribute it %u malformed, %u not their initiator's: FAIL\n",
               BzSeat, attr[BzSeat].malformed, attr[BzSeat].notInitiator);
        exitCode = 1;
      }
      /* and each receiver counted every one the library took, under
       * the counter its shape is for: the parse refuses them before it
       * reads any state, so what arrived is what is counted */
      for (i = 0; (Byz & 256) && i < N; ++i)
        if (i != BzSeat && ctr[i] && (ctr[i]->w.byzMal != ctr[i]->sc[BzSeat].malformed
                                      || ctr[i]->w.byzNotInit != ctr[i]->sc[BzSeat].notInitiator)) {
          printf("seat %u took %u of seat %u's rewritten tags for malformed and counted %u, %u for not their initiator's and counted %u: FAIL\n",
                 i, ctr[i]->w.byzMal, BzSeat, ctr[i]->sc[BzSeat].malformed, ctr[i]->w.byzNotInit, ctr[i]->sc[BzSeat].notInitiator);
          exitCode = 1;
        }
      if ((Byz & 1024) && !attr[BzSeat].noInstance) {
        printf("seat %u sent rows of broadcasts their receivers had not begun and the counters attribute it no row without an instance: FAIL\n",
               BzSeat);
        exitCode = 1;
      }
      if ((Byz & 512) && (!attr[BzSeat].initOther || byzIn)) {
        printf("seat %u sent its rows under a value a bit off and the counters attribute it %u under another value, in %u subsets after the first: FAIL\n",
               BzSeat, attr[BzSeat].initOther, byzIn);
        exitCode = 1;
      }
      if ((Byz & 64) && !attr[BzSeat].rcvRefused) {
        printf("seat %u sent hostile descriptions and none was refused: the check is blind, FAIL\n", BzSeat);
        exitCode = 1;
      }
      /* and by which checks, each counted: the bitmap's and the count's
       * read the description alone; the subset's and a member's value's
       * only where the returner holds them as one lands, so those are
       * shown, not judged */
      if (Byz & 64) {
        printf("seat %u's hostile descriptions refused by bits past n %s, the length %s, another subset %s, a member's value %s\n",
               BzSeat, wtot.descAt & 1 ? "yes" : "no", wtot.descAt & 2 ? "yes" : "no", wtot.descAt & 4 ? "yes" : "no",
               wtot.descAt & 8 ? "yes" : "no");
        if ((wtot.descAt & 3) != 3) {
          printf("seat %u's descriptions with bits past n or of the wrong length not all refused and counted: FAIL\n", BzSeat);
          exitCode = 1;
        }
      }
      for (i = 0; i < N; ++i)
        if (Byz && i != BzSeat && !(Fault && i == N - 1) && attr[i].unitBad[AC_UNIT_LEN] + attr[i].unitBad[AC_UNIT_SIG] + attr[i].unitBad[AC_UNIT_SSS] + attr[i].unitBad[AC_UNIT_RSEC]) {
          printf("seat %u is honest and %u of its parts were refused: FAIL\n", i,
                 attr[i].unitBad[AC_UNIT_LEN] + attr[i].unitBad[AC_UNIT_SIG] + attr[i].unitBad[AC_UNIT_SSS] + attr[i].unitBad[AC_UNIT_RSEC]);
          exitCode = 1;
        }
      /* a partitioned seat's rows name a position nobody can place:
       * held, and records were let go */
      if (Partitioned && (!(attr[N - 1].held || attr[N - 1].heldFull) || !tot.released)) {
        printf("seat %u is partitioned and its rows were not held under an unplaceable name, or nothing was let go: FAIL\n", N - 1);
        exitCode = 1;
      }
      /* positions left the live window: records were held */
      if (behind && !tot.retainedMost) {
        printf("the chain ran past the live window and no record was held: FAIL\n");
        exitCode = 1;
      }
      /* a declared retention is one the arm means to wrap: records were
       * let go */
      if (RetainSet && !tot.released) {
        printf("a retention of %lu bytes was declared and no record was let go: the arm did not run, FAIL\n", Retention);
        exitCode = 1;
      }
      /* -M :start: seat N-1's first record at start, the retention
       * wrapping after it, its next record from the retention's start:
       * its first copy, of that one, walks the first record to the
       * wrap, where the step to the start decides; in a ring laid from
       * 0 the first copy's tail is behind its head and the walk steps
       * nowhere */
      if (RingEnd && (!ctr[N - 1] || !ctr[N - 1]->w.ringPlaced)) {
        printf("seat %u's first record placed %lu bytes short of the retention's end: no, the arm did not run, FAIL\n",
               N - 1, RingEnd - 1);
        exitCode = 1;
      } else if (RingEnd)
        printf("seat %u's first record placed %lu bytes short of the retention's end: yes\n", N - 1, RingEnd - 1);
      /* :ek beside late units: a copy's room walk stepping past the
       * retention's end to the start (acTest.h walkEnd, any copy's),
       * shown, not judged but under -O n:w: whether a copy meets that
       * record still the oldest is the order of the late units against
       * the next record, which an arm's scene may hold */
      if (RingEnd)
        printf("seat %u's copies' room walks stepped past the retention's end to the start %u times\n", N - 1,
               ctr[N - 1] ? ctr[N - 1]->w.walkEnd : 0);

      if (RingStart) {
        printf("seat %u's first record placed at %lu: %s; its first copy's room walk stepped to the retention's start where the step decides: %u\n",
               N - 1, RingStart, ctr[N - 1] && ctr[N - 1]->w.ringPlaced ? "yes" : "no", ctr[N - 1] ? ctr[N - 1]->w.walkWrap : 0);
        if (!ctr[N - 1] || !ctr[N - 1]->w.ringPlaced) {
          printf("the first record does not fit between the start and the retention's end: the arm did not run, FAIL\n");
          exitCode = 1;
        } else if (ctr[N - 1]->w.walkWrap != 1) {
          printf("placed, and its first copy did not step there once: a next record longer than the start lets the first go"
                 " before any copy (the ring empty, laid again from 0), or no copy came: the arm did not run, FAIL\n");
          exitCode = 1;
        }
      }
    }
    /* what a correct run leaves at zero: the faults, by the row of the
     * seat they are counted to, every honest seat's row at zero, and
     * the Byzantine seat's too but for the counts its bits predict; a
     * frame refused from its length names no seat and stays in the
     * seat-wide count */
    {
      unsigned int faults;
      unsigned int named;

      faults = 0;
      named = 0;
      for (i = 0; i < N; ++i) {
        named += attr[i].malformed;
        /* -f 13: the dealer's two values, each refused or replaced
         * under the other, are its own; -f 14: its header under its
         * successor's key, refused past the signature */
        if (!AC_FAULT_OWNAPEX(Fault) || i != N - 1)
          faults += attr[i].secondApex + ((Byz & 65536) && i + 1 == RelX ? 0 : attr[i].signReplaced);
        /* -b 256's tag shapes, -b 64's description past every bit and
         * value, refused at the tag, and -b 131072's padded echoes */
        if (!(Byz & (320 | 131072)) || i != BzSeat)
          faults += attr[i].malformed + attr[i].notInitiator;
        /* -f 11, -f 12: the dealer's spent slot, refused, is its own;
         * -f 16: so is its second rotation's slot 0 */
        if ((Fault != AC_FAULT_REUSE && Fault != AC_FAULT_BOOK) || i != N - 1)
          faults += attr[i].slotReused;
        /* and -b 524288's older sign part, counted under its signer */
        if ((Fault != AC_FAULT_BELOW || i != N - 1) && !(Byz & 524288))
          faults += attr[i].offsetReplay;
        /* a signing fault's copy refused at seat 0 on its value is the
         * dealer's, as one refused at its signature gate is; so is a
         * sign part -b 8 flipped in its offset or hashes, refused on
         * its value before its signature is read, a part -b 512's
         * seat carries beside its INITIAL under another value, a
         * sign part -b 32 cut by the end's byte, whose shape is then the
         * value without the end, and -b 65536's noop where the leg's
         * INITIAL came first, not under the value it must have */
        if (((!AC_FAULT_SIGNING(Fault) && Fault != AC_FAULT_POOLS) || i != N - 1) && (!(Byz & (66088 | 524288)) || i != BzSeat))
          faults += attr[i].partOther;
        if (!(Byz & 64) || i != BzSeat)
          faults += attr[i].rcvRefused;
        /* and -f 13's: the first value's INITIAL at seat t holding the
         * second's sign part; and -b 524288's at N-2, its leg's older
         * INITIAL where the unit is held */
        if ((!((Byz & (516 | 65536)) || ((Byz & 524288) && BzSeat != N - 1)) || i != BzSeat) && (Fault != AC_FAULT_POOLS || i != N - 1))
          faults += attr[i].initOther;
      }
      /* -O m: its seat's memory counters are its refusals; every other
       * seat's stay at zero */
      malNamed = named;
      if (faults || (tot.malformed - named && !(Byz & 16384)) || tot.qDrop - (MemOnce && ctr[MemSeat] ? ctr[MemSeat]->c.qDrop : 0)
       || tot.aheadMem - (MemOnce && ctr[MemSeat] ? ctr[MemSeat]->c.aheadMem : 0)
       || (tot.asmAlloc - (MemOnce && ctr[MemSeat] ? ctr[MemSeat]->c.asmAlloc : 0) && !Refuse)
       || tot.proposeLong - ((LongAt || HufShort) && ctr[N - 1] ? ctr[N - 1]->c.proposeLong : 0)
       || (!Byz && (tot.notInitiator || (Fault != AC_FAULT_REUSE && tot.slotReused - (Fault == AC_FAULT_BOOK || PoolSame ? attr[N - 1].slotReused : 0)) || (Fault != AC_FAULT_BELOW && tot.offsetReplay)
                   || tot.secondApex - (AC_FAULT_OWNAPEX(Fault) ? attr[N - 1].secondApex : 0)
                   || tot.signReplaced - (AC_FAULT_OWNAPEX(Fault) ? attr[N - 1].signReplaced : 0)
                   || tot.initOther - (Fault == AC_FAULT_POOLS ? attr[N - 1].initOther : 0)))) {
        printf("a counter a correct run leaves at zero is not (the faults by seat, malformed, qDrop, held rows refused by memory,"
               " assembly unallocated, proposals past the bound): FAIL\n");
        exitCode = 1;
      }
      /* -e :p: the end called inside seat N-1's ask, once; that the
       * message it then gave was let go is the queue's judge */
      if (EndInAsk && (!ctr[N - 1] || ctr[N - 1]->w.endInAsk != 1)) {
        printf("-e :p: seat %u's end inside its ask called %u times, not once: FAIL\n",
               N - 1, ctr[N - 1] ? ctr[N - 1]->w.endInAsk : 0);
        exitCode = 1;
      }
      /* -I :s: -C with -U holds seat N-1 alone short of a member's sign
       * part, and -A below the cut lets its agreement go unfolded: the
       * played-back rows of the others' value broadcasts there are
       * counted stopped at seat N-1, and at no seat that folded */
      if (OlderStopped) {
        unsigned int o;

        for (o = 0, i = 0; i < N - 1; ++i)
          o += ctr[i] ? ctr[i]->w.stoppedUnfolded : 0;
        printf("-I :s: rows counted stopped at a position let go unfolded: %u at seat %u, %u at the others: %s\n",
               ctr[N - 1] ? ctr[N - 1]->w.stoppedUnfolded : 0, N - 1, o,
               !ctr[N - 1] || !ctr[N - 1]->w.stoppedUnfolded || o ? "FAIL" : "ok");
        if (!ctr[N - 1] || !ctr[N - 1]->w.stoppedUnfolded || o)
          exitCode = 1;
      }
      /* -u :k: the one length past the bound, refused at seat N-1, and
       * the message asked again and agreed */
      if (HufShort && (!ctr[N - 1] || ctr[N - 1]->c.proposeLong != 1 || !ctr[N - 1]->w.agreed)) {
        printf("-O h:%u: seat %u's proposal given no room for its stream refused %u times, its messages agreed %u: FAIL\n",
               HufShort, N - 1, ctr[N - 1] ? ctr[N - 1]->c.proposeLong : 0, ctr[N - 1] ? ctr[N - 1]->w.agreed : 0);
        exitCode = 1;
      }
      if ((QuietLeg || QuietAsk) && !Quieted) {
        printf("-O Q: seat %u quiet inside its %s: %s: FAIL\n", N - 1,
               QuietLeg == 2 ? "next send, its own leg abandoned" : QuietLeg ? "trace callback at its own leg's abandon" : "ask",
               QuietTaken ? "taken, and the seat ended on its own" : "not taken");
        exitCode = 1;
      }
      if (LongAt && (!ctr[N - 1] || ctr[N - 1]->c.proposeLong != 1 || !ctr[N - 1]->w.agreed)) {
        printf("-u :%u: seat %u's message asked answered past the bound once, refused %u times, its messages agreed %u: FAIL\n",
               LongAt, N - 1, ctr[N - 1] ? ctr[N - 1]->c.proposeLong : 0, ctr[N - 1] ? ctr[N - 1]->w.agreed : 0);
        exitCode = 1;
      }
    }
    /* -f 7: seat 0's signature refusals are the dealt fraud; any other
     * seat's are a defect.  -f 13: the first value's shard at seat t,
     * judged under the second's sign part held there, is the dealer's */
    for (i = 1; i < sizeof (tot.unitBad) / sizeof (tot.unitBad[0]); ++i)
      if (tot.unitBad[i] && !(Fault == AC_FAULT_GEOM && i == AC_UNIT_SSS)
       && !(AC_FAULT_SIGNING(Fault) && i == AC_UNIT_SIG && tot.unitBad[i] == sigAt0)
       && !(Fault == AC_FAULT_POOLS && i == AC_UNIT_RSEC && tot.unitBad[i] == attr[N - 1].unitBad[i])
       && !((Byz & (8248 | 262144 | 524288 | 1048576)) && i != AC_UNIT_MEM && tot.unitBad[i] == attr[BzSeat].unitBad[i])
       && !(MemOnce && i == AC_UNIT_MEM && ctr[MemSeat] && tot.unitBad[i] == ctr[MemSeat]->c.unitBad[i])) {
        printf("unit refused at gate %u, %u times, not the arm's fault: FAIL\n", i, tot.unitBad[i]);
        exitCode = 1;
      }
    if (Fault == AC_FAULT_GEOM && !tot.unitBad[AC_UNIT_SSS]) {
      printf("a non-derived geometry dealt and the sssMk gate never fired: the detector is blind\n");
      exitCode = 1;
    }
    /* -O: the refusal reached a position's end, and every member it
     * kept there was reported with its message (the uniformity above
     * says the same bytes as the others) */
    if (Refuse && !RefuseEver && (!tot.asmAlloc || !tot.keptMembers || tot.keptPassed != tot.keptMembers || tot.keptNow)) {
      printf("the refused search %s: FAIL\n",
             !tot.asmAlloc ? "was never refused: the arm did not run"
             : !tot.keptMembers ? "kept no member past its position's end"
             : "left a member it kept without its message");
      exitCode = 1;
    }
    /* -O S: at its stop seat N-1 still holds the member kept and
     * unreported, and says so (keptNow); every other seat reported it */
    if (RefuseEver && (!Stranded || !ctr[N - 1] || !ctr[N - 1]->c.asmAlloc || ctr[N - 1]->c.keptNow != 1
     || tot.keptNow != 1 || tot.keptPassed != tot.keptMembers - 1)) {
      printf("seat %u's memory refused member %u's search past its keeping: %s: FAIL\n", N - 1, Refuse - 1,
             !Stranded ? "it was not stranded, the arm did not run"
             : !ctr[N - 1] || !ctr[N - 1]->c.asmAlloc ? "never refused"
             : "its counters at the stop do not say one member kept unreported");
      exitCode = 1;
    }
    /* -O m: the sites its seat's memory refused (N-1, or -O w's), each once, by path; what
     * else the run is judged by is unchanged: every refusal recovered */
    if (MemOnce) {
      const char *const memName[AC_MEM_MAKE] = {"reply budget", "hand-back queue", "unit", "launch", "rotation",
                                                "noop", "distribution", "row", "row ahead", "own", "search", "put"};
      unsigned int pth;
      unsigned int bit;
      unsigned int sites;
      unsigned int at[AC_MEM_PATHS];

      /* -O m:p:k: the one site its path's count, every other marked */
      memset(at, 0, sizeof (at));
      if (MemSite) {
        sites = at[MemPath] = ctr[MemSeat] && (ctr[MemSeat]->w.memDone[MemPath] >> (MemSite - 1) & 1);
        /* -O m:p:k:r: and refused again at each reach of r after it */
        if (sites && MemAgain)
          at[MemPath] += MemAgain - ctr[MemSeat]->w.memAgainLeft;
        printf("memory refused at seat %u, %s site %u alone: %s", MemSeat, memName[MemPath], MemSite - 1,
               sites ? "reached" : "never reached");
        if (MemAgain)
          printf(", refused %u times of %u", at[MemPath], 1 + MemAgain);
        printf("\n");
      } else {
        printf("memory refused at seat %u, each site once:", MemSeat);
        for (sites = 0, pth = 0; pth < AC_MEM_MAKE; ++pth) {
          for (k = 0, bit = 0; ctr[MemSeat] && bit < 32; ++bit)
            k += (ctr[MemSeat]->w.memDone[pth] >> bit) & 1;
          sites += at[pth] = k;
          printf(" %s %u", memName[pth], k);
        }
        printf("\n");
      }
      if (!sites) {
        printf("seat %u's memory refused no site: the arm did not run, FAIL\n", MemSeat);
        exitCode = 1;
      }
      /* a unit's part refused at a site is one counted, whatever site
       * refused it, and so is a row held ahead: a refusal not taken as
       * this seat's memory is not counted as it */
      if (ctr[MemSeat] && (at[AC_MEM_UNIT] != ctr[MemSeat]->c.unitBad[AC_UNIT_MEM] || at[AC_MEM_AHEAD] != ctr[MemSeat]->c.aheadMem
                      || at[AC_MEM_PUT] != ctr[MemSeat]->c.frmRefused)) {
        printf("seat %u: unit sites refused %u, counted %u; ahead %u, counted %u; put %u, counted %u: FAIL\n", MemSeat,
               at[AC_MEM_UNIT], ctr[MemSeat]->c.unitBad[AC_UNIT_MEM], at[AC_MEM_AHEAD], ctr[MemSeat]->c.aheadMem,
               at[AC_MEM_PUT], ctr[MemSeat]->c.frmRefused);
        exitCode = 1;
      }
    }
    /* -O i: seat N-1's go refused at each framer, then gone, and the
     * run judged as any */
    if (MemMake && (!ctr[N - 1] || ctr[N - 1]->w.goRefused != 2 || ctr[N - 1]->w.memDone[AC_MEM_GO] != 3)) {
      printf("seat %u's go refused %u times, at the framers 0x%lx: FAIL\n", N - 1,
             ctr[N - 1] ? ctr[N - 1]->w.goRefused : 0, ctr[N - 1] ? ctr[N - 1]->w.memDone[AC_MEM_GO] : 0UL);
      exitCode = 1;
    } else if (MemMake)
      printf("seat %u's go refused at each framer, then gone: ok\n", N - 1);
    /* -8: a send in hand at seat 0 dropped, its record let go under it;
     * -O H: or the framer held between passes, its record kept under it */
    if (HoldKept && HoldIdle) {
      printf("seat 0's sends in hand dropped, their record let go: %u; kept positions its send in hand alone kept: %u calls\n",
             HeldGone, KeptInHand);
      if (!HeldGone && !KeptInHand) {
        printf("seat 0's held send met neither: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    } else if (HoldKept) {
      printf("seat 0's sends in hand dropped, their record let go: %u\n", HeldGone);
      if (!HeldGone) {
        printf("no send of seat 0's dropped under its record's letting go: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    /* -O F: the framer full at its seat, some Put not asked */
    if (FrmM) {
      printf("-O F: seat %u's Puts not asked, the framer full: %u\n", FrmSeat, ctr[FrmSeat] ? ctr[FrmSeat]->w.frmHeld : 0);
      if (!ctr[FrmSeat] || !ctr[FrmSeat]->w.frmHeld) {
        printf("-O F: no Put held: the arm did not run, FAIL\n");
        exitCode = 1;
      }
      /* shown, not judged: what a send left in hand meets is order
       * (acTest.h replySkipped, remakeInHand), summed over the seats */
      printf("-O F: shown, not judged, summed over the seats: leg replies owed and passed over, their legs at their"
             " count, %u; recover legs freed to be made again with a send in hand %u\n", wtot.replySkipped,
             wtot.remakeInHand);
    }
    /* -O L: the let-go held, and a recover leg's INITIAL met there */
    if (LetGo) {
      printf("-O L: seat %u's let-gos deferred %u; recover legs' INITIALs at their machines at their count, folded, the agreement held %u\n",
             N - 1, ctr[N - 1] ? ctr[N - 1]->w.letGoWaits : 0, ctr[N - 1] ? ctr[N - 1]->w.rcvAgainHeld : 0);
      if (!ctr[N - 1] || !ctr[N - 1]->w.letGoWaits || !ctr[N - 1]->w.rcvAgainHeld) {
        printf("-O L: no INITIAL met a held agreement: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    /* -O E: each scene held, released, fed, and its proof said in order */
    for (i = 0; i < NScenes; ++i) {
      struct scene *sc;

      sc = Scenes + i;
      printf("-O E %u: datagrams to seat %u held %u, fed %u, not held %u, trains not followed (all scenes) %u; released at position %u by seat %u's \"%s\"",
             i + 1, sc->to, sc->held, sc->fed, sc->over, ScTagOver, sc->at, sc->by, sc->ev);
      if (*sc->st)
        printf("; from seat %u's \"%s\": %s", sc->stBy, sc->st, sc->started ? "said" : "never");
      if (*sc->proof)
        printf("; then \"%s\" there: %s", sc->proof, sc->proved == 1 ? "said" : sc->proved ? "the position left first" : "never");
      printf("\n");
      /* a scene with a start may meet an empty window: it is judged
       * started and released, and some of what it held fed */
      if ((!sc->held && !*sc->st) || !sc->started || !sc->go || (sc->held && !sc->fed)
       || (*sc->proof && sc->proved != 1) || ScTagOver) {
        printf("-O E %u: the scene did not run: FAIL\n", i + 1);
        exitCode = 1;
      }
    }
    /* where a seat holds the value, no signature is paid to be refused by the
     * high water: only a part ahead of its (initial, v) can turn on one */
    if (Fault == AC_FAULT_REUSE && tot.hwLate >= tot.slotReused) {
      printf("the payload at the first payload's slot: all %u refusals paid a signature first: FAIL\n", tot.hwLate);
      exitCode = 1;
    }
    if (Fault == AC_FAULT_BELOW && tot.hwLate >= tot.offsetReplay) {
      printf("the payload below the second payload's slot: all %u refusals paid a signature first: FAIL\n", tot.hwLate);
      exitCode = 1;
    }
    /* a unit landing past its position's end is in the record, unless the room
     * for it would let the position go */
    printf("units past their position's end %u (%u on the member's broadcast), records written again %u, no room %u, taking %u\n",
           tot.lateUnit, tot.lateDist, tot.recCopy, tot.recCopyNoRoom, tot.recUnits);
    if (tot.lateUnit > tot.recUnits) {
      printf("units past their position's end reached no record: FAIL\n");
      exitCode = 1;
    }
    /* -C 2: seat N-1 holds one exchange part of seat 0's unit, below
     * T, so it keeps the member at its position's end, its record
     * without it, and the unit seat 0's recover leg brings it is the
     * record's copy: the arm's own counts, at seat N-1 */
    if (Censor == 2 && (!ctr[N - 1] || !ctr[N - 1]->c.keptMembers || !ctr[N - 1]->c.recCopy || !ctr[N - 1]->c.recUnits)) {
      printf("-C 2: seat %u kept %u members and wrote %u records again, taking %u parts: the arm did not run, FAIL\n", N - 1,
             ctr[N - 1] ? ctr[N - 1]->c.keptMembers : 0, ctr[N - 1] ? ctr[N - 1]->c.recCopy : 0,
             ctr[N - 1] ? ctr[N - 1]->c.recUnits : 0);
      exitCode = 1;
    }
    if (LateDist && !tot.lateDist) {
      printf("no member's own re-send landed past its position's end: the arm did not run, FAIL\n");
      exitCode = 1;
    }
    if (NoDesc) {
      printf("descriptions said alone, with nothing held to carry the seat that asked: %u\n", tot.descAlone);
      if (tot.descAlone < 2) {
        printf("%s: the arm did not run, FAIL\n", tot.descAlone ? "the first cut, said once: not again when asked again"
               : "no seat with nothing to carry was asked");
        exitCode = 1;
      }
      /* :e: the description owed past the last link's leaving, said */
      if (NoDescEnd) {
        printf("-4 :e: seat 1's descriptions to seat %u said past its last link's leaving: %u\n", NoDescAsk,
               ctr[1] ? ctr[1]->w.descPast : 0);
        if (!ctr[1] || !ctr[1]->w.descPast) {
          printf("-4 :e: none: the arm did not run, FAIL\n");
          exitCode = 1;
        }
      }
    }
    /* -0: a description owed when its record was let go goes with it;
     * whether one is owed then is order (the asker's next ask against
     * the answer to its last), so that count is shown, not judged but
     * under -O n:g, where a scene holds that order, and the judge is that
     * none is said from a record let go */
    if (DescWait) {
      printf("descriptions owed when their record was let go: %u (shown, not judged but under -O n:g: order); seat 1 said %u alone, %u"
             " before the wait\n", wtot.descGone, ctr[1] ? ctr[1]->c.descAlone : 0, DescWait);
      if (!ctr[1] || ctr[1]->c.descAlone > DescWait || (wtot.descGone && ctr[1]->c.descAlone != DescWait)) {
        printf("seat 1 said a description its record's letting go took: FAIL\n");
        exitCode = 1;
      }
    }
    if (LatePast) {
      printf("machines built back for a part of a unit its record lacked, its dealer past the position: %u\n", tot.latePast);
      if (!tot.latePast) {
        printf("none was built: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    /* -O q:n, -O k:n: the table each starts small grew */
    if (Knobs.qCap && !wtot.qGrown) {
      printf("-O q: no seat's hand-back queue grew: the arm did not run, FAIL\n");
      exitCode = 1;
    }
    if (Knobs.keptFirst && !wtot.keptGrown) {
      printf("-O k: no seat's kept table grew: the arm did not run, FAIL\n");
      exitCode = 1;
    }
    if (Knobs.qCap || Knobs.keptFirst)
      printf("tables grown: the hand-back queue %u, the kept table %u\n", wtot.qGrown, wtot.keptGrown);
    /* an agreement let go says nothing it had not put to the framer
     * (ac.c, at its let-go: no sweep asked of it, no send of it begun,
     * none of its messages put to the framer past it, each asserted).
     * Shown, not judged, each order: the pass's steps it ended, its
     * sends in hand dropped, its sends owed cleared */
    printf("at a let-go, shown, not judged: steps ended inside the pass %u, sends in hand dropped %u, sends owed"
           " cleared %u\n", wtot.letGoStep, wtot.letGoHand, wtot.letGoOwed);
    printf("the newest record's description owed a seat that had not named it %u; recover units not said, the returner past them %u;"
           " exchange units and values left out %u, passed over late in leaving %u\n", tot.descBehind, tot.legPast, tot.unitPast, tot.unitLate);
    /* -Z twice and no cut, on the executor: every seat's rows have named
     * the newest position at every other while the chain idles, and it is
     * silent.  On real threads an honest seat may be slow, and is said it */
    if (Exec && Pause2Len && lossless && !Cut && !Byz && tot.descBehind) {
      printf("nothing lost, and a seat was owed the newest position's description %u times: FAIL\n", tot.descBehind);
      exitCode = 1;
    }
    /* -O n: each count the arm's scene is for, its own side's */
    if (Need) {
      unsigned int nc[sizeof (NeedSet) - 1];
      unsigned int nj;

      nc[0] = wtot.keptGrownLeave;
      nc[1] = ctr[N - 1] ? ctr[N - 1]->w.walkEnd : 0;
      nc[2] = wtot.descGone;
      nc[3] = wtot.dataBeside;
      nc[4] = wtot.unlikeHeld[0][0];
      nc[5] = wtot.unlikeHeld[1][0];
      nc[6] = wtot.unlikeHeld[1][1];
      nc[7] = wtot.letGoHand;
      /* what the other seats' passes between two ticks said again, to seat N-1, and
       * none of it counted where a tenth as much went to one another:
       * a seat heard from is owed nothing a base tick on */
      {
        unsigned long to;
        unsigned long by;
        unsigned int j;

        for (to = by = 0, i = 0; i + 1 < N; ++i)
          for (j = 0; (ctr[i] || got[i]) && j < N; ++j)
            if (j + 1 == N)
              to += ctr[i] ? ctr[i]->sc[j].sweptRow : got[i]->sc[j].sweptRow;
            else
              by += ctr[i] ? ctr[i]->sc[j].sweptRow : got[i]->sc[j].sweptRow;
        nc[8] = to / 10 >= by ? to : 0;
      }
      nc[9] = tot.descBehind;
      nc[10] = tot.legPast;
      nc[11] = wtot.saidAgain;
      nc[12] = ctr[N - 1] ? ctr[N - 1]->c.unitPast - ctr[N - 1]->w.outPast : 0;
      nc[13] = ctr[N - 1] ? ctr[N - 1]->w.outPast : 0;
      nc[14] = ctr[N - 1] ? ctr[N - 1]->w.firstPast : 0;
      nc[15] = ctr[N - 1] ? ctr[N - 1]->w.owedPast : 0;
      printf("the arm's counts: kept table grown at a leaving %u (of %u), seat %u's walks past the retention's end"
             " %u, descriptions owed at a let-go %u, data parts beside a rotation or noop %u, data parts unlike the"
             " one held: a value broadcast's by length %u, by bytes %u, an exchange's by length %u, by bytes %u;"
             " sends in hand dropped at a let-go %u; passes' between two ticks to seat N-1, next to none to another, %u\n",
             nc[0], wtot.keptGrown, N - 1, nc[1], nc[2], nc[3], nc[4], wtot.unlikeHeld[0][1], nc[5], nc[6], nc[7], nc[8]);
      for (nj = 0; nj < sizeof (NeedSet) - 1; ++nj)
        if ((Need >> nj & 1) && !nc[nj]) {
          printf("-O n:%c: its count 0: the arm did not run, FAIL\n", NeedSet[nj]);
          exitCode = 1;
        }
    }
    if (LapseWord && (!ctr[0] || !ctr[0]->w.lapseGo)) {
      printf("-o w: seat 0's record never held seat 1's word that it was owed nothing, so seat %u's part never came: the arm did not run,"
             " FAIL\n", N - 1);
      exitCode = 1;
    }
    if (LapseAt) {
      printf("a seat's word that it was owed nothing lapsed %u times\n", tot.lateWord);
      if (!tot.lateWord) {
        printf("no unit landed under a seat's word that it was owed nothing: the arm did not run, FAIL\n");
        exitCode = 1;
      }
    }
    if (TagAudit) {
      printf("the framer's question: %u arrivals it would have refused, %u of them proved or replied to here\n",
             wtot.tagPred, wtot.tagBad);
      if (wtot.tagBad || !wtot.tagPred) {
        printf("the framer's question %s: FAIL\n", wtot.tagBad ? "would have refused what moved a seat" : "found nothing: the arm did not run");
        exitCode = 1;
      }
    }
    if (Fault == AC_FAULT_REUSE && (!wtot.faultDealt || !tot.slotReused || !tot.hwLate)) {
      printf("the payload at the first payload's slot %s: the arm did not run\n",
             !wtot.faultDealt ? "was never signed" : !tot.slotReused ? "reached no seat's gate with that slot agreed"
             : "was refused past a signature nowhere, seat 0 sent no value among them");
      exitCode = 1;
    }
    if (Fault == AC_FAULT_BELOW && (!wtot.faultDealt || !tot.offsetReplay || !tot.hwLate)) {
      printf("the payload below the second payload's slot %s: the arm did not run\n",
             !wtot.faultDealt ? "was never signed" : !tot.offsetReplay ? "reached no seat's gate with a higher slot agreed"
             : "was refused past a signature nowhere, seat 0 sent no value among them");
      exitCode = 1;
    }
    /* -f 13: seat t holds the second value's sign part ahead of the
     * (initial, v) and the first's replaces it; seats 0..t-1, the second
     * value's (initial, v) held, are dealt the first's unit at every
     * sweep, and once the first is accepted there, that value alone
     * judges it: held, and exchanged */
    if (Fault == AC_FAULT_POOLS && (!wtot.faultDealt || (!PoolHold && !attr[N - 1].signReplaced) || wtot.heldOther < MaxByz
                                    || (PoolHold && (!ctr[N - 1] || !ctr[N - 1]->w.poolHeld))
                                    || (!PoolHold && !wtot.offReplaced != !PoolSame))) {
      printf("the second value %s: the arm did not run\n",
             !wtot.faultDealt ? "was never dealt"
             : !PoolHold && !attr[N - 1].signReplaced ? "replaced no sign part held ahead of its (initial, v)"
             : wtot.heldOther < MaxByz ? "left a seat holding its (initial, v) without the first's unit once the first was accepted"
             : PoolHold ? "-f 13:h: the dealer dropped nothing to seat t"
             : PoolSame ? "-f 13:o: replaced no sign part at its own offset"
             : "replaced a sign part at its own offset, not the next");
      exitCode = 1;
    }
    /* -f 13:i: the first value's INITIALs to seat t dropped, its unit
     * lands there with no (initial, v) held, beside the second's sign
     * part: a second apex, refused at once, counted at seat t */
    if (PoolInit && (!ctr[MaxByz] || !ctr[MaxByz]->w.poolNoInit)) {
      printf("-f 13:i: seat %u refused no unit as a second apex with no (initial, v) held, by its trace: the arm did not"
             " run, FAIL\n", MaxByz);
      exitCode = 1;
    } else if (PoolInit)
      printf("-f 13:i: seat %u refused %u units as a second apex with no (initial, v) held\n", MaxByz,
             ctr[MaxByz]->w.poolNoInit);
    /* and a seat holding the second's (initial, v) echoes nothing of
     * it, nor does any correct seat, nor exchanges under it; the
     * seats below t exchanging the first's unit there are shown, not
     * judged: a leg starts only where X is in the position's subset,
     * which a dealer whose broadcast completes late may not be */
    if (Fault == AC_FAULT_POOLS) {
      unsigned int echo;

      for (echo = 0, i = 0; i < N - 1; ++i)
        if (ctr[i])
          echo += ctr[i]->w.poolEcho;
      printf("the second value at position %u: %u ECHOs, READYs or legs under it by correct seats; exchange legs of X"
             " there below t:", PoolAt, echo);
      for (i = 0; i < MaxByz; ++i)
        printf(" %u", ctr[i] ? ctr[i]->w.poolLeg : 0);
      printf("\n");
      if (!PoolAt || echo) {
        printf("the second value: %s, %u ECHOs, READYs or legs under it by correct seats: FAIL\n",
               PoolAt ? "seen at its position" : "never seen dealt", echo);
        exitCode = 1;
      }
    }
    /* -f 16: a seat meets a sweep's copy of the second rotation at its
     * position, live there, past a later fold that took the dealer: the
     * slot's rule holds no longer (the high water stands at the later
     * position), and the book refuses it, the successor it installed
     * another */
    /* -f 17: the rotation the seats folded, presented again at the
     * first payload's place: the same value at its slot, the successor
     * the book installed, so accepted as the value presented again */
    if (Fault == AC_FAULT_AGAIN && (!wtot.faultDealt || !wtot.hwAgain)) {
      printf("the rotation presented again %s: the arm did not run\n",
             !wtot.faultDealt ? "was never signed" : "was folded as a member at no seat");
      exitCode = 1;
    } else if (Fault == AC_FAULT_AGAIN)
      printf("the rotation presented again, folded as its signer's value at the high water: %u seats' folds\n", wtot.hwAgain);
    if (Fault == AC_FAULT_BOOK && (!wtot.faultDealt || !wtot.booked)) {
      printf("the second rotation %s: the arm did not run\n",
             !wtot.faultDealt ? "was never signed" : "reached no seat's book");
      exitCode = 1;
    }
    if (AC_FAULT_SIGNING(Fault) && !wtot.faultDealt) {
      /* the dealer was left out before the payload that carries the
       * fault: the arm did not run, which is not a verdict on the gate */
      printf("the fault was never dealt: the dealer's payload at slot %u came too late for -n %u; the arm did not run\n",
             Fault == AC_FAULT_SPLIT || Fault == AC_FAULT_TWOKEY ? SLOT_PAY + 1 : SLOT_PAY, Count);
      exitCode = 1;
    } else if (Fault == AC_FAULT_TWOKEY && !wtot.valOther) {
      /* seat 0 holds the value and never the unit, so the dealer deals
       * it again at every sweep, and past the accept each copy is
       * verified under the successor and is not the value accepted */
      printf("the header signed under the dealer's successor reached no seat past its accept: the arm did not run\n");
      exitCode = 1;
    } else if (Fault == AC_FAULT_SLOTZERO && !wtot.slotKind) {
      /* seat 0 holds no (initial, v) and no part of the payload, so the
       * slot 0 copy passes its gate to the signature, and the slot rule
       * refuses it ahead of every root's work */
      printf("the payload's apex signed at slot 0 reached no seat's slot rule: the arm did not run\n");
      exitCode = 1;
    } else if (AC_FAULT_SIGNING(Fault) && Fault != AC_FAULT_TWOKEY && !sigAt0 && !otherAt0) {
      printf("%s and seat 0 refused it at neither its signature gate nor its value: the detector is blind\n",
             Fault == AC_FAULT_TWOFACE ? "a payload's apex dealt in a rotation's shape"
             : Fault == AC_FAULT_TWOSLOT ? "a payload's apex signed at a second slot"
             : "a payload's apex signed by the dealer's successor");
      exitCode = 1;
    }

    /* -T: one seat at a time, what it put and got in each phase: the
     * kinds by class -- the agreement's rows I/E/R, the value
     * broadcasts' I/E/R/B, the legs' I/E/R/B, the recover legs' I/E/R/B
     * -- to each other seat, carried or dropped at its egress, and from
     * each other seat */
    if (NLinks) {
      unsigned int sx;
      unsigned int ph;
      unsigned int o;

      printf("\n--- one seat's wire by phase (-T): put to its egress, carried | dropped, and got from its ingress;"
             " acs I/E/R  dist I/E/R/B  leg I/E/R/B  rcv I/E/R/B ---\n");
      for (sx = 0; sx < N; ++sx)
        for (ph = 0; ph < NLinks; ++ph) {
          const unsigned int *pp;

          pp = LinkPos[sx][ph];
          printf("seat %u phase %u at %lu ms: folded %u; its rows named %u..%u, rows got named %u..%u,"
                 " %u behind its newest fold, %u under a name not minted here\n",
                 sx, ph + 1, LinkAt[ph], LinkFold[sx][ph], pp[0], pp[1], pp[2], pp[3], LinkOld[sx][ph], LinkAhead[sx][ph]);
          for (o = 0; o < N; ++o) {
            const unsigned int *a;
            const unsigned int *b;
            const unsigned int *c;

            if (o == sx)
              continue;
            a = LinkPut[sx][ph][o];
            b = LinkCut[sx][ph][o];
            c = LinkGot[sx][ph][o];
            printf("  to %u: %u/%u/%u %u/%u/%u/%u %u/%u/%u/%u %u/%u/%u/%u | %u/%u/%u %u/%u/%u/%u %u/%u/%u/%u %u/%u/%u/%u"
                   "   from %u: %u/%u/%u %u/%u/%u/%u %u/%u/%u/%u %u/%u/%u/%u\n", o,
                   a[0], a[1], a[2], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15],
                   b[0], b[1], b[2], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15], o,
                   c[0], c[1], c[2], c[4], c[5], c[6], c[7], c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]);
            a = LinkRec[sx][ph][o];
            for (c = a; c < a + 16 && !*c; ++c)
              ;
            if (c < a + 16)
              printf("    of the carried, from a record: %u/%u/%u/%u\n", a[12], a[13], a[14], a[15]);
          }
        }
    }

    {
      int rb;
      int pfd;
      socklen_t rl;

      printf("\n--- rsecFrm counters (tag %u, shard %u, hmac %u, gate %u; ",
             AC_TAG_SIZE(CommitSz), Shard, HmacSz, (unsigned int)HALFSIPHASH_HSH_SZ);
      /* a seat's receive buffer, this kernel's default; under -V no
       * socket, the host's nothing to the run */
      if (Exec)
        printf("the executor's wire) ---\n");
      else {
        rb = 0;
        if ((pfd = socket(AF_INET, SOCK_DGRAM, 0)) >= 0) {
          rl = sizeof (rb);
          getsockopt(pfd, SOL_SOCKET, SO_RCVBUF, &rb, &rl);
          close(pfd);
        }
        printf("a seat's receive buffer %d bytes) ---\n", rb);
      }
    }
    printf("seat     egrMsg  egrFrg  egrFull egrAgn  egrWaitMs igrFrg  igrGate igrAuth igrDup "
           "igrLate igrMsg  igrDcd  igrEvict\n");
    egrMsg = 0;
    igrMsg = 0;
    igrRefused = igrUnmarked = igrRepeat = igrDupAll = 0;
    igrHash = 0;
    egrFrg = 0;
    igrFrg = 0;
    wSent = wRecv = wUnread = wStressed = wDrain = wRefused = wNoBufs = wPushed = wPushSame = 0;
    for (i = 0; i < N; ++i) {
      struct rsecFrmEgrCtrs ec;
      struct rsecFrmIgrCtrs ic;

      if (!ctr[i]) {
        printf("%-5u no counters: the seat did not answer the stop\n", i);
        exitCode = 1;
        continue;
      }
      ec = ctr[i]->ec;
      ic = ctr[i]->ic;
      egrMsg += ec.msg;
      igrMsg += ic.msg;
      igrRefused += ic.refusedMsg;
      igrDupAll += ic.dup;
      igrUnmarked += ic.unmarked;
      igrRepeat += ic.repeat;
      igrHash += ic.hash;
      egrFrg += ec.frg;
      igrFrg += ic.frg;
      wSent += ctr[i]->w.sent;
      wRecv += ctr[i]->w.recv;
      wUnread += ctr[i]->w.unread;
      wDrain += ctr[i]->w.cutDrain;
      wStressed += ctr[i]->w.stressed + ctr[i]->w.dqLeft;  /* -L's held at the stop: in flight, never sent */
      wRefused += ctr[i]->w.refused;
      wNoBufs += ctr[i]->w.noBufs;
      if ((ctr[i]->c.frmRefused && !(MemOnce && i == MemSeat)) || ctr[i]->w.dqDrop) {
        printf("seat %u: the loop lost what it held (egress framer %u, -L %u)\n",
               i, ctr[i]->c.frmRefused, ctr[i]->w.dqDrop);
        exitCode = 1;
      }
      wPushed += ctr[i]->w.pushed;
      wPushSame += ctr[i]->w.pushSame;
      if (ctr[i]->c.sendRefused != ctr[i]->w.pushed || ctr[i]->w.pushOther) {
        printf("seat %u: sends refused %u, its socket pushed back %u; the send after one another datagram %u: FAIL\n",
               i, ctr[i]->c.sendRefused, ctr[i]->w.pushed, ctr[i]->w.pushOther);
        exitCode = 1;
      }
      printf("%-5u %-7u %-7u %-7u %-7u %-9lu %-7u %-7u %-7u %-6u %-7u %-7u %-7u %-u\n"
            ,i
            ,ec.msg, ec.frg, ec.full, ec.again, ec.wait / 1000
            ,ic.frg, ic.hash, ctr[i]->c.igrAuth, ic.dup + ic.refused, ic.late
            ,ic.msg, ic.dcd, ic.evict);
      /* under -b 128, 2048 or 4096 every proof refused is seat BzSeat's,
       * and under any -b its re-sends of one tag may differ, so a train
       * a loss left short is completed from another and fails its proof
       * there: the HMAC failures counted under any other name are an
       * honest seat's word refused; but seat N-1's under -O Y, which
       * fails them for every seat */
      if ((ic.hash && !(Byz & 16384)) || ic.shape
       || (ctr[i]->c.igrAuth != (Byz ? ctr[i]->sc[BzSeat].authBad : 0) && !(SayFalse && i == N - 1))) {
        printf("seat %u: refused a correct seat's word (gate %u, geometry %u, HMAC %u",
               i, ic.hash, ic.shape, ctr[i]->c.igrAuth);
        if (ctr[i]->c.igrAuth) {
          printf("; by the name it carried:");
          for (k = 0; k < N; ++k)
            if (ctr[i]->sc[k].authBad)
              printf(" seat %u %u", k, ctr[i]->sc[k].authBad);
        }
        printf(")\n");
        exitCode = 1;
      }
    }
    /* -b 16384: its datagrams under a sender they do not name refused
     * at the gate, and its messages shorter than their proof refused
     * there, before any sender is read: neither is anyone's, so each is
     * expected in the seat-wide counts alone */
    if ((Byz & 16384) && (!igrHash || tot.malformed == malNamed)) {
      printf("seat %u's frames: %u refused at the gate, %u malformed under no name: the arm did not fire, FAIL\n",
             BzSeat, igrHash, tot.malformed - malNamed);
      exitCode = 1;
    }
    /* The wire, from the seats' own counts at the stop: every datagram
     * a seat's sendto took was received, was taken unread by a cut's
     * end, is still unread in a socket -- in flight, so the counters
     * are a cut, not a reconciliation -- or is the kernel's loss, a
     * full receive buffer on the way.  The declared network's drops are
     * before the sendto, and a send the kernel refused is its loss
     * too.  A loss in the kernel is fair loss to BPR like any other,
     * never a failure; a run that sees one sends harder than its
     * physics carries, which the counts say.  With nothing in flight
     * and nothing lost the counts must reconcile exactly. */
    {
      struct dq *q;

      for (ScLeft = 0, q = ScQ; q; q = q->next)
        ++ScLeft;
    }
    wStressed += ScLeft + ScOver;        /* -O E's held at the stop, and not held: the network's */
    /* -O E's held at the stop and not held were sent, to the network, and
     * are its, as the declared network's drops are, never sent */
    wSent -= ScLeft + ScOver;
    dropped = wSent >= wRecv + wUnread + wDrain ? wSent - wRecv - wUnread - wDrain : 0;
    printf("datagrams sent %u, received %u, unread at the stop %u, taken unread at a cut's end %u, lost in the kernel %u;"
           " dropped by the declared network %u, refused at the send %u; the kernel pushed back %u\n",
           wSent, wRecv, wUnread, wDrain, dropped, wStressed, wRefused, wNoBufs);
    if (wSent < wRecv + wUnread + wDrain) {
      printf("more datagrams received or taken unread than sent: MISMATCH\n");
      exitCode = 1;
    }
    /* SIZING: an arm that declares a sizing's -S and sets only what
     * acSize sized runs the deployment its -W and -S declare, so what
     * its sweeps sent again within capacity, its passes past their tick
     * and what the kernel dropped toward it are the sizing's misses, by
     * seat, for acSize: feedback, never a failure.  The re-sends are
     * what the framer took from a sweep, so the agreements' hold the
     * INITIALs a pass's turns fire, none where no patience runs out */
    if (sized && !Disturbed)
      for (i = 0; i < N; ++i) {
        unsigned int cl[4];
        unsigned int to;
        unsigned int kd;
        unsigned int c;
        unsigned int j;

        if (!ctr[i])
          continue;
        for (c = 0; c < 4; ++c)
          for (cl[c] = 0, j = 0; j < 4; ++j)
            cl[c] += ctr[i]->c.said[AC_SAID_SWEEP][c][j];
        for (to = 0, j = 0; j < N; ++j)
          if (ctr[j])
            to += ctr[j]->w.sentTo[i];
        kd = to >= ctr[i]->w.recv + ctr[i]->w.unread + ctr[i]->w.cutDrain
           ? to - ctr[i]->w.recv - ctr[i]->w.unread - ctr[i]->w.cutDrain : 0;
        printf("SIZING: seat %u within capacity: sweep re-sends by class (dist, legs, agreements, recover) %u %u %u %u;"
               " passes past their tick %u; datagrams the kernel dropped %u\n",
               i, cl[AC_CLS_DIST], cl[AC_CLS_LEG], cl[AC_CLS_ACS], cl[AC_CLS_RCV], ctr[i]->c.passLong, kd);
      }
    if (wPushed)
      printf("sends the sockets pushed back %u, each offered again next: the same datagram %u\n", wPushed, wPushSame);
    if (PushEvery && (!ctr[N - 1] || !ctr[N - 1]->w.pushSame)) {
      printf("-9: no send of seat %u's pushed back and offered again: the arm did not run\n", N - 1);
      exitCode = 1;
    }
    if (DescHold) {
      unsigned long hb[3];
      unsigned int hm[3];
      unsigned int k;
      unsigned int liftTick;
      unsigned int foldTick;
      unsigned int leftTick;

      pthread_mutex_lock(&FoldMu);
      liftTick = DescLiftTick;
      foldTick = DescFoldTick;
      leftTick = DescLeftTick;
      pthread_mutex_unlock(&FoldMu);
      for (i = 0; i < N; ++i) {
        if (!ctr[i])
          continue;
        for (hm[0] = hm[1] = hm[2] = 0, hb[0] = hb[1] = hb[2] = 0, k = 0; k < 4; ++k) {
          hm[0] += ctr[i]->w.rcvSaid[0][k];
          hm[1] += ctr[i]->w.rcvSaid[1][k];
          hm[2] += ctr[i]->w.rcvSaid[2][k];
          hb[0] += ctr[i]->w.rcvBytes[0][k];
          hb[1] += ctr[i]->w.rcvBytes[1][k];
          hb[2] += ctr[i]->w.rcvBytes[2][k];
        }
        printf("-1: seat %u's recover legs' talk%s: before the lift %u messages %lu bytes (INITIAL %u); after it at the held position"
               " %u messages %lu bytes (INITIAL %u, BESIDE %u), elsewhere %u messages %lu bytes; recover legs started %u, %u by the lift\n",
               i, i == N - 1 ? ", its own" : " to the last seat", hm[0], hb[0], ctr[i]->w.rcvSaid[0][BRACHA87_INITIAL], hm[1], hb[1],
               ctr[i]->w.rcvSaid[1][BRACHA87_INITIAL], ctr[i]->w.rcvSaid[1][BRACHA87_BESIDE], hm[2], hb[2],
               ctr[i]->c.recoverStarts, ctr[i]->w.startsAtLift);
      }
      if (ctr[N - 1]) {
        for (hm[0] = 0, k = 0; k < N - 1; ++k)
          hm[0] += ctr[N - 1]->sc[k].resent;
        printf("-1: seat %u: descriptions dropped %u; an INITIAL at its machine at its count %u, the machine started again %u,"
               " past the let-go %u; lifted at tick %u, folded at %u, a position let go at %u; rows refused unproved %u, of them re-sends %u;"
               " liveMost %u, passLong %u, ticks %u\n",
               N - 1, ctr[N - 1]->w.descHeld, ctr[N - 1]->w.rcvAgain, ctr[N - 1]->w.rcvAgainLive, ctr[N - 1]->w.rcvAgainLate,
               liftTick, foldTick, leftTick, ctr[N - 1]->c.copy, hm[0], ctr[N - 1]->c.liveMost, ctr[N - 1]->c.passLong, ctr[N - 1]->c.ticks);
      }
      if (!ctr[N - 1] || ctr[N - 1]->w.rcvAgain == ctr[N - 1]->w.rcvAgainLate) {
        printf("-1: no recover leg's INITIAL met seat %u's machine of it at its count at a live position: the arm did not run\n", N - 1);
        exitCode = 1;
      } else if (ctr[N - 1]->w.rcvAgain - ctr[N - 1]->w.rcvAgainLate != ctr[N - 1]->w.rcvAgainLive) {
        /* each met at a position unfolded here, or its agreement not let
         * go: the machine started again, so its HOLDING retires S's leg */
        printf("-1: seat %u's machines at their count met %u times at a live position and started again %u: FAIL\n",
               N - 1, ctr[N - 1]->w.rcvAgain - ctr[N - 1]->w.rcvAgainLate, ctr[N - 1]->w.rcvAgainLive);
        exitCode = 1;
      }
    }
    printf("fragments sent %u, received %u\n", egrFrg, igrFrg);
    if (lossless && !wUnread && !dropped && !wRefused && !wStressed && egrFrg != igrFrg) {
      printf("nothing in flight, nothing lost, and the fragment counts differ: MISMATCH\n");
      exitCode = 1;
    }
    if ((Censor && !wtot.censored) || (HoldTo && !wtot.held) || ((Cut || CutEgr || CutUnit || CutAgr || LapseAt || StrandAt || OwnOnly || NoDesc || LatePast || SplitM || NLinks) && !wtot.cut)) {
      printf("the declared cut, censor or hold dropped nothing: the arm did not fire, FAIL\n");
      exitCode = 1;
    }
    printf("a train ended by a fragment at an index it held, a new send: %u; refusals left without a mark %u\n",
           igrRepeat, igrUnmarked);
    printf("egress messages %u, ingress messages %u, refused from the tag %u", egrMsg, igrMsg, igrRefused);
    if (wUnread)
      printf(" (a cut: %u datagrams in flight)", wUnread);
    else if ((dropped || wRefused) && !lossless)
      printf(" (the kernel lost %u datagrams: not reconciled)", dropped + wRefused);
    else if (dropped || wRefused) {
      unsigned int lostFrg;
      unsigned int unitGot;
      unsigned int unitSent;

      /* the kernel's loss on a lossless network, m = 0: each fragment
       * lost takes at most one message and at most one unit's part, so
       * what is short is short by at most the fragments lost, and what
       * is over is over as the lossless identity allows, -b 524288's
       * INITIALs sent as sign parts landing as unit parts as in the
       * lossless branch below */
      lostFrg = egrFrg >= igrFrg ? egrFrg - igrFrg : 0;
      unitGot = tot.inDunit + tot.inXunit + tot.lossUnit + tot.routedUnit;
      unitSent = tot.unitSent + (unitGot > tot.unitSent ? unitGot - tot.unitSent < wtot.byzOld
                                 ? unitGot - tot.unitSent : wtot.byzOld : 0);
      printf(" (the kernel lost %u datagrams, %u fragments: messages %u short, unit parts %u short, each within them",
             dropped + wRefused, lostFrg, egrMsg > igrMsg + igrRefused + tot.loss ? egrMsg - igrMsg - igrRefused - tot.loss : 0,
             unitSent > unitGot ? unitSent - unitGot : 0);
      if (egrFrg < igrFrg
       || egrMsg > igrMsg + igrRefused + tot.loss + lostFrg || igrMsg + igrRefused + tot.loss > egrMsg + tot.loss + igrUnmarked
       || unitSent > unitGot + lostFrg || unitGot > unitSent + tot.lossUnit + tot.routedUnit + igrUnmarked) {
        printf(": MISMATCH");
        exitCode = 1;
      }
      printf(")");
    }
    else if (lossless && wStressed)
      printf(" (the bandwidth dropped, or -L or -O E held at the stop, %u datagrams: not reconciled)", wStressed);
    else if (lossless) {
      unsigned int over;
      unsigned int overUnit;

      /* Lossless: every egress message delivered once or notified lost
       * (the framer's LRU can still evict a slow multi-shard train
       * under the single-shard churn; the notification is the receipt,
       * and BPR re-serves it), and every unit sent received or so
       * notified -- the framer's counts and the classes' agree.  An
       * evicted train's late shards open a second partial entry the LRU
       * can evict again, so one message can be notified twice, and a
       * train refused and left without its mark can be asked again: the
       * identity is exact without either and, with them, over by at
       * most their count. */
      {
        unsigned int unitGot;
        unsigned int unitSent;
        unsigned int merged;

        unitGot = tot.inDunit + tot.inXunit + tot.lossUnit + tot.routedUnit;
        igrMsg += igrRefused;
        over = igrMsg + tot.loss - egrMsg;
        /* -b 524288's INITIALs it sent as sign parts land as unit parts,
         * those put and not still held or refused at the stop */
        unitSent = tot.unitSent + (unitGot > tot.unitSent ? unitGot - tot.unitSent < wtot.byzOld
                                   ? unitGot - tot.unitSent : wtot.byzOld : 0);
        overUnit = unitGot - unitSent;
        /* -L: a re-send whose fragments land among its original's, held
         * apart by the delay, is the same train's (the same tag, the
         * same bytes): one delivery, its fragments duplicates.  So under
         * a delay the count may fall short by at most the duplicates */
        merged = DelayMs && egrMsg > igrMsg + tot.loss && egrMsg - igrMsg - tot.loss <= igrDupAll
               ? egrMsg - igrMsg - tot.loss : 0;
        printf(" (lossless, m=0: %s with %u notified lost, %u refused unmarked; unit parts %u sent, %u received"
               " + %u notified or of an instance not live there: %s)",
               egrMsg == igrMsg + tot.loss ? "reconciled"
               : merged ? "reconciled net of re-sends merged with their originals under -L"
               : igrMsg + tot.loss > egrMsg && over <= tot.loss + igrUnmarked
                 ? "reconciled net of a train notified twice or asked again"
               : "MISMATCH",
               tot.loss, igrUnmarked, unitSent, tot.inDunit + tot.inXunit, tot.lossUnit + tot.routedUnit,
               unitSent == unitGot ? "ok"
               : unitGot < unitSent && unitGot + merged >= unitSent ? "ok net of the merged"
               : unitGot > unitSent && overUnit <= tot.lossUnit + tot.routedUnit + igrUnmarked ? "ok net of it"
               : "MISMATCH");
        if ((igrMsg + tot.loss + merged < egrMsg || (!merged && over > tot.loss + igrUnmarked))
         || (unitGot + merged < unitSent || (unitGot > unitSent && overUnit > tot.lossUnit + tot.routedUnit + igrUnmarked)))
          exitCode = 1;
      }
    }
    printf("\n");

    /* every seat that answered the stop frees its seat, acFree with
     * whatever it still holds, before the process ends: a seat thread
     * outlives no chain */
    {
      unsigned int answered;

      for (answered = 0, i = 0; i < N; ++i)
        answered += ctr[i] != 0;
      if (Exec) {
        while (Freed < answered && execStep(0, 0))
          ;
        if (Freed < answered) {
          fprintf(stderr, "-V: no seat can run, at %lu.%06lu s, %u of %u seats freed\n", ExecS, ExecU, Freed, answered);
          ExecStall = 1;
        }
        Freed = 0;
      } else {
        pthread_mutex_lock(&FoldMu);
        while (Freed < answered)
          pthread_cond_wait(&FreedCv, &FoldMu);
        Freed = 0;
        pthread_mutex_unlock(&FoldMu);
      }
    }
    for (i = 0; i < N; ++i) {
      free(got[i]);
      free(ctr[i]);
    }
    if (sub)
      for (i = 0; i < N * Slots; ++i)
        free(sub[i]);
    if (msg)
      for (i = 0; i < N * Slots * N; ++i) {
        if (msg[i] && msg[i]->msgLen)
          memset(msg[i]->msg, 0, msg[i]->msgLen);
        free(msg[i]);
      }
    free(sub);
    free(msg);
    free(expected);
  }

  /* -R: the reboot.  The chain has ended at every seat that could end
   * it; the operator deals the next one afresh, as it dealt this one:
   * every seat a new process minting a new identity, since no key
   * outlives its process, new pair secrets, so nothing this chain put
   * on the wire, replayed or from a seat still running in it,
   * authenticates in the next, and the genesis the final hash.  The
   * seat dead here is back; the next chain's seats bind the ports past
   * this one's. */
  if (reboot && !exitCode) {
    printf("the reboot: a fresh deal, every seat back, the genesis the final hash\n\n");
    reboot = 0;
    rebooted = 1;
    wasDead = Dead;
    free(ByzTag);                       /* -b 256 and -f 13: one chain's */
    ByzTag = 0;
    ByzTags = 0;
    PoolAt = 0;
    memcpy(genesis, next, CommitSz);
    free(mesh);
    mesh = 0;
    for (i = 0; i < N; ++i) {
      free(blob[i]);
      blob[i] = 0;
      free(pub[i]);
      pub[i] = 0;
      if (opFd[i] >= 0)
        opClose(opFd[i]);
      opFd[i] = -1;
      quiet[i] = 0;
    }
    Cut = CutEgr = CutUnit = CutAgr = LapseAt = StrandAt = OwnOnly = NoDesc = DescWait = LatePast = CutFrom = 0;
    CutAll = CutAtEnd = Dead = Partitioned = Stranded = Quieted = QuietTaken = CutPast = 0;
    QuietAt = 0;
    BackMs = 0;
    memset(Folded, 0, sizeof (Folded));
    memset(Left, 0, sizeof (Left));
    memset(LeftMs, 0, AC_SEATS * Slots * sizeof (*LeftMs));
    memset(Ended, 0, sizeof (Ended));
    memset(SentAt, 0, sizeof (SentAt));
    ApiLate = 0;
    memset(HwAt, 0, N * Slots * sizeof (*HwAt));
    memset(FoldMs, 0, AC_SEATS * Slots * sizeof (*FoldMs));
    BasePort += N;
    goto deal;
  }

shutdown:
  if (mesh)
    memset(mesh, 0, (unsigned long)N * N * AC_PSK);
  free(mesh);
  free(Seen);
  free(ByzTag);
  free(RelPart);
  free(RelLen);
  while (ScQ) {
    struct dq *q;

    q = ScQ;
    ScQ = q->next;
    free(q);
  }
  for (i = 0; i < N; ++i) {
    free(blob[i]);
    free(pub[i]);
    if (opFd[i] >= 0)
      opClose(opFd[i]);
  }
  if (ExecStall)
    exitCode = 1;
  return (exitCode);

usage:
  fprintf(stderr,
    "usage: acTest -W bps [-D drop] [-L delayms[:f][:n]] [-B burstms] [-K burstdrop]\n"
    "            [-d shardus] [-p baseport]\n"
    "          [-r tick[:legs]] [-g patience] [-c ticks]\n"
    "            [-u blobbytes[r][:k]] [-F dgram] [-H sign[:commit]] [-k kdf]\n"
    "            [-n instances] [-e step[:p]] [-E k] [-s signings] [-z lagticks] [-w slowness] [-v seats]\n");
  fprintf(stderr,
    "            [-x cutticks[:l] | rK] [-7] [-X egressticks] [-U legticks[:l] | r] [-O at:m] [-C] [-S ms | k:m] [-y cutstart | e | pP] [-Y] [-Z from|fK:len|fK]\n"
    "            [-T ms|Nt=pairs/...] [-Q positions] [-G bytes]\n"
    "            [-3 ticks] [-4 ticks[:e|:a]] [-0 count] [-5 1|2] [-N ticks] [-9 sends] [-J copies] [-I copies[:s]] [-h]\n"
    "            [-A sweeps] [-M bytes | [k[/d]]r] [-m entries] [-P phases] [-i] [-b mask] [-2] [-f fault] [-a]\n"
    "            [-6 positions] [-R] [-t] [-V seed[:jitter]] N t\n");
  fprintf(stderr,
    "  N   seats (3-%d)\n"
    "  -W  bits/s a seat sends, required: UDP has no back pressure, the seats pace to it\n"
    "  t   max byzantine (N > 3t); the SSS threshold T is above t and above 1\n",
    AC_SEATS);
  fprintf(stderr,
    "  -D  percent of datagrams lost at each send; -L each one delayed 0..ms, uniform, the most\n"
    "      declared as the path's one-way delay, :f each one ms exactly; :n every seat's ingress\n"
    "      framer table n entries in place of -m's, its floor or not\n"
    "  -B  -D shaped into bursts of this mean in ms; -K the loss in a burst (default 90)\n"
    "  -d  the inter-shard pacing in us, in place of the derived\n"
    "  -p  the first seat's UDP port (default 42000): seat i binds it + i, and under -R the next chain the N past those\n");
  fprintf(stderr,
    "  -r  tick[:legs], the tick in ms in place of the derived; :legs the exchange legs' cadence, a tick at least,\n"
    "      else derived whether the tick is given or not\n");
  fprintf(stderr,
    "  -g  patience in sweeps in place of the derived 2 and the sweeps -D and -B retry; the abandon, -A, sits above it, at t > 0 at least one agreement with a member gone\n"
    "  -c  the tick cap, a guard only (default 128 x the last call's position, plus -o's ticks, plus 4 x the\n"
    "      abandon x ceil(legs / tick))\n");
  fprintf(stderr,
    "  -n  seat i calls the end at its n-th fold, proposing a message for every position before it but the rotations\n"
    "      its signing context is due, position 1 among them (default 1: no message, the rotation and the end)\n"
    "  -e  seat i calls the end at its (n + i x step)-th fold, proposing a message for every position before it;\n"
    "      :p seat N-1 calls it inside its first ask, then gives a message\n"
    "  -E  seats 0..k-1 alone call the end: no end comes, and the harness stops the seats\n");
  fprintf(stderr,
    "  -R  once the chain ends, a second from its final hash under a fresh deal, every seat back, on the ports past the first's\n");
  fprintf(stderr,
    "  -u  each seat's blob in bytes (default 200); r after the bytes, a blob nothing compresses; :k seat N-1's k-th asked answered past the bound\n"
    "  -s  2^s one-time signings a signing context, the first its rotation (1..8, default 2)\n"
    "  -P  phases an agreement may run, 1..85, in place of the byte's 85\n"
    "  -F  datagram bytes (default 1232, 508 where a long is 32 bits); -H sign hash[:commit hash]; -k kdf hash\n");
  fprintf(stderr,
    "  -T  the directed links over time: ms=pairs (or Nt=pairs, N ticks) phases split by '/', ab the link a to b,\n"
    "      '*' all\n");
  fprintf(stderr,
    "  -x  seat N-1's ingress, and its egress unless -X, is cut for this many ticks from the go; :l ends inside the live windows;\n"
    "      rK, until every other seat has made K records\n"
    "  -7  and the cut holds until every other correct seat has let go of the position after seat N-1's last fold\n"
    "  -1  with -7, seat N-1's recover descriptions dropped until a leg's INITIAL meets its machine at its count:\n"
    "      1 the first, 2 one from every seat whose description was dropped\n");
  fprintf(stderr,
    "  -8  seat 0's framer full under a kept record's send, the -x cut holding until seat 0 keeps one\n");
  fprintf(stderr,
    "  -X  seat N-1's egress alone is cut for this many ticks from the go\n"
    "  -U  seat N-1's ingress of the exchange alone is cut for this many ticks from the go; :l ends inside the live\n"
    "      windows; r, until its first position goes to the retention\n"
    "  -q  seat N-1's ingress of the agreement alone is cut for this many ticks from the go\n"
    );
  fprintf(stderr,
    "  -l  the framer's refusals from a tag asked and not obeyed, each held to what the seat did\n"
    "  -j  a member's own re-send expected past its position's end, the record to take it\n"
    "  -o  ticks, a unit held back the one a returner needs: seat N-1's own data part comes to seat 0 only past them (w: past seat 1's word)\n");
  fprintf(stderr,
    "  -3  seat N-1 hears only the rows of its own broadcasts until this tick: owed nothing, nothing to fold on\n"
    "  -4  seat 2 hears no agreement before this tick and no recover leg of seat 3's, seat 1's first description to it\n"
    "      cut: a second only seat 1, with no unit to carry, can say; :e, all of seat 1's to it cut through the tick\n"
    "      seat 1's last link leaves its window in (with -e); :a, seat 0 the seat that asks in place of seat 2\n");
  fprintf(stderr,
    "  -0  with -4, past this many said, seat 1's descriptions alone wait, owed, until a record is let go under one\n");
  fprintf(stderr,
    "  -5  1, seat 0 dealt nothing by seat N-1 until it is back, seat N-1 frozen past the position until seat 0\n"
    "      retains it: its re-send the one unit that brings seat 1 to T (6 1); 2, seat 0 dealt its INITIAL and\n"
    "      sign part and no data part until back\n"
    "  -N  with -f 4, seat 0 gets seat N-1's data part from it never and from the others only from this tick\n"
    "  -9  seat N-1's socket pushes back every this many sends, as a full send buffer does\n");
  fprintf(stderr,
    "  -J  every datagram a seat sends goes this many times more, outside the bandwidth: the network's copies\n"
    "  -I  every datagram a seat sends, and every tick, brings this many of its past ones, drawn at random: the\n"
    "      network's recording; :s, with -C and -U and -A below the cut, seat N-1 alone lets a position go\n"
    "      unfolded and the rows played back to it there are counted stopped\n"
    "  -h  -I's recording holds only the datagrams carrying a recover leg's INITIAL\n");
  fprintf(stderr,
    "  -O  at:m, seat N-1's memory refuses member m's search, s the search's buffers or p the pool's, until kept, S ever;\n"
    "      m, every allocation of its own and every library call failing so, once, at its first reach;\n");
  fprintf(stderr,
    "      m:p:k, site k of path p alone; i, the making at each site, then seat N-1's go at each framer;\n"
    "      m:p:k:r, and at its next r reaches; w:s, -O m's refusals at seat s, not N-1; b:s, under -2,\n"
    "      the Byzantine seat s, not N-2;\n"
    "      c:s, the seats' clock wrapping s seconds after the start (c:Nt, N ticks);\n");
  fprintf(stderr,
    "      H, -8's hold between passes too; L, seat N-1's let-go held at the count until a recover leg's INITIAL meets it there;\n"
    "      F:s:m:k, seat s's framer full the first k of every m turns of its loop (0 < k < m <= 1000000, not with -8);\n");
  fprintf(stderr,
    "      E:F:T:C:K:V:X:P:[S,]e[:p], F's datagrams to T carrying class C (a d l r), kind K (i e r b), part V\n"
    "      (s d n, with b) of member X at position P (0 any; - any in F C K V X) held from S's line (if given)\n"
    "      until T's trace says e at P, then fed T; p said after there.  S and e: a letter, m, @s, /q, a member,\n"
    "      seat and position if not X, T and P; p a letter and m;\n");
  fprintf(stderr,
    "      u under threshold, d description held, a accepted, r reported, D DISCOVER, f folded, k kept,\n"
    "      l leaves, c record copied again, o X's leg by X opened, x a part replaced, R a row of m's naming a\n"
    "      retained position, M a record's machines let go, z a description asked past the end's abandon;\n");
  fprintf(stderr,
    "      q:n, every seat's hand-back queue starting at n entries; k:n, its kept table first grown to n;\n"
    "      h:k, seat N-1's distribution streams past their first room, its k-th proposal's given none;\n");
  fprintf(stderr,
    "      n:c..., the counts the arm's scene needs nonzero, by letter: k the kept table grown at a leaving;\n"
    "      w seat N-1's copy's walk past the retention's end; g a description owed\n"
    "      at its record's let-go;\n");
  fprintf(stderr,
    "      a a data part beside a rotation or noop; s a value broadcast's data part where\n"
    "      one of another length is held (X's recover leg of its own too); x an exchange's so; y an exchange's\n"
    "      of that length, other bytes; h a send in hand dropped at its agreement's let-go; p the others' small\n"
    "      passes saying again to seat N-1, and next to nothing to one another;\n");
  fprintf(stderr,
    "      b the newest record's description owed a seat that had not named it; f a recover leg's unit not said,\n"
    "      the returner past it; d a held description said again, the reason a seat launched;\n");
  fprintf(stderr,
    "      J, with -Z twice and -x, T seats' descriptions played back to seat N-1 under a name let go;\n"
    "      Y, with -Z twice and -x, each description to seat N-1 again under a proof that fails;\n");
  fprintf(stderr,
    "      Q, seat N-1 quiet inside its trace callback at its own leg's abandon; Q:e, inside its next send; Q:k, its k-th ask\n"
    "  -C  1, seat 0 sends seat N-1 no (initial, v) of its own and no unit, ever; 2, and seat 2 no part of seat 0's\n"
    "  -6  seats 0..t-1 send no INITIAL of their own under positions 1..this until each folds it:\n"
    "      no correct seat echoes them, so the N - t members are the others, seat N-1 among them\n");
  fprintf(stderr,
    "  -w  seats 0..-v less one are this many times slower: each sleeps that less one times its processor time\n"
    "  -z  seat N-1 holds each new proposal's INITIAL this many ticks: the laggard;\n"
    "      -z l, its value's INITIAL and unit said once to each other seat and lost there\n");
  fprintf(stderr,
    "  -S  ms[/ms], the host's answer a sizing measured, and to a row, declared as hostMs and rowHostMs and\n"
    "      never applied; or\n"
    "      k:m, seats 0..k-1 receive no READY of seat N-1's value for m ticks: one BA's inputs split\n");
  fprintf(stderr,
    "  -y  the cut begins at this tick, not the go, or e once seat N-1's value of the ending link is out, or pP once its INITIAL of position P is; -Y the cut is every seat's: the network dark\n"
    "  -Q  seat N-1 frozen from the tick -y names until the others let go of this many positions past it: a stopped process\n"
    "  -G  seat N-1's socket receive buffer in bytes, below the system's default: a smaller host's\n");
  fprintf(stderr,
    "  -Z  from:len, every seat but N-1 proposes nothing from this tick (fK: its own fold of position K) for this many\n"
    "      ticks (fK: to its own fold of K): the chain idles; given again, fK:len, a second pause past the first, not with -R\n"
    "  -A  the ticks an instance runs before it stops: its abandon, paid out of t (default twice the least the seat takes)\n");
  fprintf(stderr,
    "  -M  a seat's retention in bytes (k/dr: k/d records of the longest, r one): the records behind the live window (default 16 MiB);\n"
    "      :start after either, seat N-1's first record at start and the retention wrapping after it;\n"
    "      :ek after either, that record ending k bytes short of the retention's end, the ring wrapping past it\n"
    "  -m  every seat's ingress table in entries, at least its floor, 0 the floor (default the floor)\n");
  fprintf(stderr,
    "  -i  seat N-1 proposes nothing: its positions launch on the others' rows, its noop its input\n");
  fprintf(stderr,
    "  -b  seat N-1 rewrites its tags: 1 no annotations, 2 random names on its agreement rows, 4 its INITIAL under the genesis;\n"
    "      and its exchange parts: 8 a sign part byte, 16 a data part byte, 32 a unit's part a byte short,\n"
    "      64 a description rewritten, 8192 every other noop or rotation sign part as a data part of a byte or two;\n");
  fprintf(stderr,
    "      256 every fourth tag of a shape no correct seat sends; 512 its rows of classes 1-3 under a value\n"
    "      a bit off; 1024 its echoes of broadcasts of its receiver's not begun; and its proofs: 128 every one\n"
    "      failing, 2048 those of a row's later copies, 4096 those of its recover legs' data parts and\n"
    "      descriptions, neither with 128; 16384 every sixteenth message under the receiver's or no seat's\n");
  fprintf(stderr,
    "      name, or one byte of its payload with no HMAC; 32768 with 2048 its recover legs to a\n"
    "      seat on a schedule from what that seat holds of them, its copies but one past the\n"
    "      description unproved; 65536 another position's noop first on its recover leg to seat N-1\n"
    "      at position 1 (-2 -x -7 -n 1); 131072 every fourth echo padded to two shards; 262144 its own\n");
  fprintf(stderr,
    "      value's data parts in turn a byte off and its legs' a byte short; 524288 every other INITIAL\n"
    "      to a seat of an exchange leg of X's, or of its own value, as its first sign part of X's two\n"
    "      positions back or more (with -f 7 or 15, the dealer that never rotates; with -2, at N-2\n"
    "      beside it, its exchange legs alone, each replayed, the old INITIAL and then the part);\n");
  fprintf(stderr,
    "      1048576 every other noop or rotation sign part of its own value broadcast as a data part, not with 262144;\n"
    "      2097152, alone, nothing but its agreement rows, and those under the records each seat holds, oldest first;\n"
    "      4194304, with -Z twice, its descriptions to seat N-1 under one name nobody mints\n"
    "      -2 the seat is N-2 (t >= 2, or -o), and with -O b:s seat s below N-1\n");
  fprintf(stderr,
    "  -f  seat N-1's fault: 1 a shard, 2 a share, 3 the geometry, 4 the ciphertext,\n"
    "      5 every share but the last T, 6 a padding byte, 7 two-faced, 8 split (-n below 2^s),\n"
    "      9 a shard of one leaf and a share of another, 10 one apex at two slots,\n"
    "      11 the second payload at the first's slot (-6 2),\n");
  fprintf(stderr,
    "      12 the third payload at the first's slot, below the second's (-6 3),\n"
    "      each one's INITIAL kept from seat 0; 13 two values for one position: the second's\n"
    "      INITIAL to seats 0..t-1 beside the first's unit, its sign part to seat t first;\n"
    "      13:h, seat t nothing more of that position; 13:w, the second's data part too, then nothing;\n"
    "      13:i, the first's INITIALs to seat t dropped four ticks; 13:o, the second at the first's slot\n");
  fprintf(stderr,
    "      14 the second payload's header signed by the successor too, at its slot, to seat 0;\n"
    "      15 the payload's apex signed at slot 0 too, to seat 0, its INITIAL kept from seat 0;\n");
  fprintf(stderr,
    "      16 a second rotation of the first context, its copies past its next payload's fold (-A 64);\n");
  fprintf(stderr,
    "      17 its rotation presented again, folded as the value at its high water;\n"
    "      18 its first payload's message let go, the payload dispersed: the empty message\n");
  fprintf(stderr,
    "  -a  with -f 1..6 or 9 and t >= 2, not -b or -C: seat N-2, the dealer's accomplice,\n"
    "      sends its exchange parts to seat 0 alone\n"
    "  -t  the state trace, one line per transition\n"
    "  -V  one thread, the executor's: its clock moved to the next event, its wire (arrival at -W's\n"
    "      wire time, up to jitter us later), every draw the seed's; one seed, the same run; not with\n"
    "      -G, -w or -R\n");
  return (1);
}
