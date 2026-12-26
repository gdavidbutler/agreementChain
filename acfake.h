/*
 * agreementChain - one seat of a chain of agreements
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

#ifndef ACFAKE_H
#define ACFAKE_H

#include <stdio.h>

/*
 * BUILDING AN APPLICATION ON THE FAKE: advice to whoever writes one.
 * The fake lets the application be written and tested whole while
 * agreementChain itself waits for the end.
 *
 * What to read, and what not to.  The agreement library's README, whole:
 * without it a design slides back to request and response.  Then this
 * tree's README through "Building an application", ac.h, and this file.
 * Not ac.c, nor the README's "Deploying" and past it: ticks, sweeps,
 * legs, records and sizes are the chain's, and an application that needs
 * one of them to be right is wrong.  Where the fake and ac.h disagree,
 * the fake is wrong: mend it, never code around it.
 *
 * The one shape.  A seat of the application is a state machine over the
 * chain's delivery.  It proposes, and it acts on what is delivered, the
 * same at every seat.
 *   - Write down every call the application takes and, beside each, where
 *     it is proposed and where it takes effect.  A call that reads what
 *     another seat can change is one of them: answered from this seat's
 *     own copy, it is answered by a seat that may be cut off and not
 *     know it.  A call with no place in that list is the defect, and the
 *     fake cannot see it: it knows only what is proposed.
 *   - That list whole, and running plainly, comes before anything put
 *     around it: a limit, a cache, a defense against a call nobody
 *     makes.  Each of those is a mechanism with states of its own.  Add
 *     one only for a case you can write down that the list gets wrong,
 *     and ask whoever the application is for before adding what they did
 *     not ask for.
 *   - Nothing takes effect ahead of its delivery, at the seat that
 *     proposed it either.  If something would have to be undone, it was
 *     done too soon.
 *   - A position is delivered once its chain report and the message
 *     report of every other member are in, in position order and, within
 *     one, ascending seat, this seat's own message from what it proposed.
 *     The reports come in any order within a position, and their pointers
 *     last only for the call: copy.
 *   - What is done at delivery reads the delivered bytes and the state
 *     alone: no clock, no randomness, no name or limit of this host.
 *   - A message has no guarantee of a turn.  The chain report says
 *     whether it landed; left out, it is offered again, the same bytes.
 *     acAvailable is said again after each chain report: a 1 keeps
 *     nothing.  propose answers at once, and with none is a good answer.
 *   - Never a timer on the chain, nor a count of positions that finds a
 *     seat dead: slow and dead look alike.  That a seat is outside a
 *     delivered subset is a fact every seat has at the same place in the
 *     order, so a rule may rest on it; the seat it was about reads the
 *     same subset later, so the rule has an answer for that seat too.
 *   - Agreed is not true.  A message is another seat's word: check every
 *     field of it, and refuse a bad one alike at every seat.  A verdict
 *     with no message is delivered as nothing, by its outcome alone.
 *   - Checking a message is not checking the application.  What a
 *     message must not do is make correct seats differ or stop.  That a
 *     faulty seat may ask for something foolish, and get it alike at
 *     every seat, is not a defect to build against.
 *   - A seat that cannot do at a delivery what the state says is done
 *     there (its disk full, its files not as they were) is no longer
 *     alike.  It stops: it applies nothing more, answers nobody, and
 *     calls acQuiet, and passes over the reports it is still owed of
 *     the position in hand.  Merely having nothing to propose is not stopping:
 *     its noops keep it in the subsets, present to every rule that rests
 *     on a seat's being outside one.
 *   - A process that ends takes its seat with it: it comes back in the
 *     next chain, under a new deal, never in this one, and here its
 *     second go is refused.  What it must keep, the application keeps.
 *
 * Where other processes ask through a seat.  They are the seat's own
 * host's matter, and the chain knows nothing of them, so two things are
 * the application's to settle before the rest is written:
 *   - What the seat takes for one asker, and how it knows that one has
 *     ended.  A socket's end is not always its process's: a child may
 *     have inherited a copy.  On its own host a seat can know a process
 *     is gone, as it never can of another seat.
 *   - What an end does.  Where the asker held anything the other seats
 *     know of, its end is a call like the rest: proposed, delivered, and
 *     ahead of the calls of any asker that came after it.
 * An asker is answered at the delivery, so one whose seat is cut off
 * waits.  Its seat cannot tell it more: it does not know.
 *
 * How to set it up.  The application includes ac.h alone and compiles
 * the same for both; only its test program includes this file.  The fake is
 * one process, so all of a seat's state hangs from its acCb.ctx, no
 * globals, and its files from a directory of its own: then n copies run
 * here.  In order: acFakeNew; for each seat acInit; acDeal of every
 * other seat's acPub, any secret; acGo; then each seat's loop on acWork,
 * a thread a seat or one loop over all of them.  Start at n = 4, t = 1:
 * at t = 0 one seat away stops the chain.
 *
 * What to test, each with every seat's state compared at the same
 * position, which is the test that matters.  With t= and m= alone the reports
 * come in one order, the chain's first, and a seat is left out only
 * where this host ran it late: a run like that proves little.
 *   s=, d=        always on: messages ahead of their chain report too
 *   l=            always on once the plain run passes: messages left out
 *   x=, acFakeOut  one seat out of every subset, then back: whatever it
 *                 held when it went
 *   acFakeCut     a seat cut in the middle of each thing the application
 *                 does, the others going on, then healed far behind
 *   acFakeCutAfter  its message landed and it does not know
 *   v=            a member with no message
 *   m=            small, so a long message must be split, and its parts
 *                 meet every case above between them
 *   acFree        a seat gone for good, the others going on
 *   acEnd         every seat's, and a next chain from acFakeFinal
 * and one copy that proposes bytes the application never would: the
 * fake's adversary leaves out and delays, and lies in v= alone.  r= repeats
 * the fake's choices, not the clock or the threads, so print it, and do
 * not trust one passing run.
 *
 * A test is worth what it can fail.  Run each against the application
 * without what it is there for, and see it fail, before believing that
 * it passes.  Before comparing a seat's files or answers, wait until
 * that seat has applied the position: another seat's being there says
 * nothing of it.  A test that fails once in several runs is a fault not
 * yet found, in the application or in the test; find which before going
 * on.  And where the repair of one fault brings the next, the fault is
 * in the shape: go back to the list, and do not repair again.
 *
 * What not to conclude.  Nothing about cost: a position is microseconds
 * here, and on a chain with a seat gone it waits out every patience.  So
 * no batching, no caching and no shortcut for speed until the slow
 * version is right and the real chain has been measured.  And nothing
 * about the chain: a test of whether the seats agree is agreementChain's
 * own, already made.
 *
 * What waits for the end, the application being done here: a list to
 * keep, not to work on.  Link ac.o and its objects in place of acfake.o,
 * the application unchanged, and add what the fake has none of:
 *   - the wire: the loop, the sockets, the send callback's refusals, as
 *     example/acUDP.c and example/seat.c have them.  Reports and asks
 *     then come inside acInput as well as acWork, so no lock of the
 *     application's may assume which
 *   - the deal: secrets, addresses and the genesis across hosts
 *   - acSize on every host, and msgMax read back from acPar, which is
 *     why the application takes it from there from the first day
 *   - the retention: released called, and a seat behind the oldest
 *     record cut off for good, to come back in the next chain
 *   - the times: a call that lasts, a position with a seat gone, an end
 *     run of minutes
 * then the tests above again, across hosts, with a seat's process stopped
 * and its network cut in place of the hooks.
 */

/*
 * acfake: the test program's side of the fake seat (acfake.c), which defines
 * agreementChain's ac.h for a caller in this process.  Nothing here is
 * ac.h's: a caller of ac.h includes ac.h alone; only its test program, which
 * stands for the network, the adversary and the operator, includes this.
 *
 * The deal's chain, made by the operator before any seat's go: its seats
 * find it by the genesis their go carries.  knobs, "key=value,...",
 * m= always among them:
 *   t=n         the seats that may be Byzantine, n > 3t (default 0); the
 *               deal's acPar.t must say the same
 *   P=us        the patience: a position waits this long past its
 *               (n - t)th input for the rest (default 5000)
 *   A=us        the end run's abandon: a seat past the last link's gate
 *               is quiet this long after, where a seat is still behind it
 *               (default 10000000); declared, as the chain's abandon is,
 *               no floor derived: a seat still behind once the others'
 *               end runs are over, cut or slow, is behind for good
 *   x=seat      the adversary keeps that seat out of every subset it can
 *               (t > 0)
 *   l=pct       the adversary leaves each member out at this chance, at
 *               most t a position, never below n - t members
 *   L=seat:us   that seat's link: what it sends and what reaches it, us
 *               later than the others'
 *   d=min:max   microseconds a position's subset waits, once it could close
 *   s=min:max   microseconds each report waits at each seat, apart
 *   S=bits      2^bits signing offsets a context, the first its rotation
 *               (default 2); the deal's acPar.mlsS must say the same
 *   m=bytes     the chain's longest message, required: every seat's
 *               acPar.msgMax, which the deployment's sizing (acSize)
 *               gives at the deal's suites; a caller that leaves msgMax
 *               0, since ac.h derives it, is given the newest chain's of
 *               its n, t and widths, so the chain is made before acInit
 *   dgram=bytes, loss=pct  the deal's acPar.dgramMax and lossPct, of the
 *               physics m= is derived from: taken, nothing here derives
 *   v=seat:pct  that seat's payloads, at this chance, reported with no
 *               message: a faulty dealer's
 *   r=seed
 */
struct acFake;

/* the genesis commitSz bytes, the commit role's width, and signSz the
 * sign role's, each what every seat's acPar derives */
struct acFake *acFakeNew(int seats, const char *knobs, const unsigned char *genesis, unsigned int commitSz, unsigned int signSz);
/* the network cuts the seat off both ways (cut 1) or heals it (cut 0);
 * one quiet or freed stays silent through a heal */
void acFakeCut(struct acFake *, int seat, int cut);
/* cut the seat as the k-th position from now that takes its payload
 * closes: the others fold it, the seat learns nothing; an acFakeCut of
 * the seat before then, a heal too, takes this back */
void acFakeCutAfter(struct acFake *, int seat, int k);
/* the seat is cut now */
int acFakeCutNow(struct acFake *, int seat);
/* the adversary keeps the seat out of every subset it can (on 1), as x=
 * does, one seat at a time, or stops keeping it out (on 0); t > 0 */
void acFakeOut(struct acFake *, int seat, int on);
/* the seat's payloads that have landed in a subset */
unsigned long acFakeLanded(struct acFake *, int seat);
/* the position this seat last folded */
unsigned int acFakeFolded(struct acFake *, int seat);
/* the acWork calls this seat's caller has made */
unsigned long acFakeWorked(struct acFake *, int seat);
/* return once every seat not cut or quiet has passed the last position's gate
 * with nothing more to launch, but a seat healed past what could carry
 * it to the last link (the seats' callers keep calling acWork); a seat
 * whose caller asked for the end launches until the chain ends, so with
 * some asking, but t or fewer, it does not return */
void acFakeDrain(struct acFake *);
/* the chain's final hash once more than t seats have folded its last
 * link, else 0: what a
 * next chain's genesis is, as more than t seats' reports say it */
const unsigned char *acFakeFinal(struct acFake *);
void acFakeStats(struct acFake *, FILE *);
/* once every seat of it is freed (acFree) */
void acFakeFree(struct acFake *);

#endif
