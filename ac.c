/*
 * agreementChain - a chain of agreements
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
 * ac.c - a chain of dispersals over BKR94 Agreement[Q]: one seat,
 * driven by its caller over UDP.  N seats run instance after instance;
 * in each, every seat is the initiator of its own distribution and a
 * recipient of every other's, they agree on a subset of the
 * distributions and assemble every member's payload, and the chain's
 * head folded with the subset and every member's hash -- a payload's
 * message hash, a rotation's or a noop's value -- is the next head.
 *
 * THE CHAIN, from one seat.  A position is one Agreement[Q], and its
 * NAME is the chain hash before it, the link the fold of the position
 * before it minted: position 1's is the dealt genesis.  Every row of a
 * position carries the name in its tag, which is Bracha's tag raised
 * one level: within one agreement "all messages sent in the kth round
 * by process p will be tagged with (p, k)", since asynchrony keeps
 * several broadcasts alive at once [Bracha87 Section 3], and a chain
 * keeps several agreements alive at once the same way, so the tag is
 * (name, ba, q, k).  A seat routes a row to the position whose name it
 * minted itself; a row whose name it has not minted yet it holds until
 * it does, as Bracha stores a later round's message till that round;
 * and the records it keeps are keyed by the same name.  Nothing here
 * numbers a position on the wire: a number is a counter with a wrap,
 * and the chain runs for no bounded length.  The name is public, the
 * chain the reports publish, and carries no secret.  The seat launches
 * position 1 at the go, every seat's rotation, and the next position
 * when the one in hand has folded here and there is a reason to: its
 * caller has a message to propose (acAvailable), or a rotation of its
 * the last subset left out is presented again, or another seat's rows
 * under the name the fold just minted are held here, or a row under a
 * name this seat has not minted has arrived since its last launch, a
 * position past its head existing at that sender.  Where its signing
 * context leaves the position a payload slot, this seat's input is
 * asked of the caller then (propose): its message, or, with none, its
 * noop.  Nothing here queues a proposal: the position's chain report
 * says what became of it, and the caller decides there what to propose
 * next, the same bytes again if it likes.  A position is every seat's
 * agreement on every seat's input [BKR94 Agreement[Q]], so one seat's
 * message launches the position at every seat, and an idle chain
 * launches nothing.  It launches under the mask keys as that fold left
 * them; a position's machines -- its ACS seat, its value broadcasts, its legs,
 * their re-sends -- run on under its own mask step, overlapping what
 * follows, each to its abandon count, the deployment's abandon: under
 * unbounded latency any count is one the network can outlast, so the
 * count is the deployment's reading of its physics, paid out of t in
 * liveness, never safety: the papers' agreement properties count what
 * correct seats sent and need no bound on their later silence.  Each
 * re-sends what it owes to the seats not recorded as having it, which
 * is BPR, retry in the face of silence at its cadence, the most that can
 * be done about silence, and the ACS seat's own value broadcast among
 * that is the seat's presence at the position.  Those machines are the
 * LIVE WINDOW.  A position folded here whose machines have all
 * abandoned leaves a RECORD -- its subset, every member's agreed value,
 * the book at its launch, this seat's unit of each member, its own
 * distribution -- in the RETENTION, the declared bytes, the retention
 * parameter, the newest record overwriting the oldest, so nothing here
 * decides when to evict.  The two cut the seats into three windows:
 * participating, its rows routed to live machines; returning, its rows
 * naming a recorded position, which RECOVER carries a position a round
 * trip; behind the oldest record, partitioned for good, until the
 * operator intervenes.  A seat that folded a position never agrees it
 * again; one that has not keeps its agreement there running until it
 * has the subset, and where the others' machines there are gone,
 * recovery gives it the subset it missed.  The harness's arm (-C, -U):
 * a dealer that sends one seat nothing of its own, with the exchange
 * toward that seat dark, leaves that seat holding every other unit,
 * owing nothing and saying nothing, and the unit it was never dealt
 * comes by the others' legs alone, whenever the exchange returns.
 * Every communication is a Figure 1 of the library's, or the
 * description beside one said alone: nothing is asked.  A seat that does
 * not fold an instance launches nothing after it.
 * RECOVERY is the exchange carried to one seat.  A row naming a
 * position this seat retains is evidence, and the question is the one a
 * live row asks: does this seat have a machine to deal with it?  A
 * recover leg's row is fed to its machine, the initiator's INITIAL
 * opening one here, at a position folded here or not.  Any other row is
 * its sender's, nothing where its own word says it is owed nothing here (a
 * later position named, or HOLDING on the legs run toward it): else, where
 * no recover leg of this seat's runs toward that
 * seat at the position, this seat starts them, for every member X whose
 * unit it holds under X's agreed value, its own among them, one
 * bracha87Fig1 point to point, n = 2 and t = 0, this seat initiating
 * and the sender, the returner, the other process: v = X's agreed
 * value, and beside it this seat's unit of X -- the exchange unit
 * re-masked for the returner, or its own distribution's unit to it --
 * and the position's DESCRIPTION, its subset and every member's agreed
 * value.  No recover leg of X's value goes to X, which dealt it.  It is
 * BPR's like any leg: re-sent to the returner until its HOLDING, the
 * unit and the description held, or its abandon count -- its INITIAL
 * and unit no longer than until the returner names a later position,
 * but for this seat's own value's -- after which the next row naming
 * the position, HOLDING unheard, starts it again, the same v and the
 * same bytes beside it; what an abandoned machine received goes with
 * it, and the record stays.  The seat holding the record never runs the
 * agreement again: recovery has no consensus to reach.  A part of a
 * member's distribution to this seat landing after the record was
 * written goes into the ring too, a newer copy of the record at the
 * head, the first keeping the position's place in the ring's order.
 * The head overwriting that first record at the retention's tail is
 * this seat's abandon of the position, and the only forgetting.  A row
 * is a row "received at previous steps" [Bracha87 Section 2.1] whenever
 * it lands.  COMPLETE: the seat's own agreement, on the others' rows;
 * or, whichever comes first, and where the others' agreements are gone
 * the only way, DISCOVER: T descriptions alike, from distinct seats,
 * beside their recover legs or alone [the chain's own count, since the library agrees
 * values and never what rides beside one: at most t seats are faulty
 * and T > t, so one of the T is a correct seat's, and a correct seat
 * describes only what its agreement decided, the same at every correct
 * seat; the count is of the in-tag senders the dealt tier verified, a
 * description being no Figure 1 value].  The seat folds, mints the next
 * name, launches the next and reads what it held under that name.
 * Nothing is launched on silence, and nothing is let go on it.  Of where
 * a seat is this seat keeps that seat's own word, the newest position
 * its proved rows have named (NAMED), which only rises: at an older one
 * it is owed nothing, so a row of its there starts nothing and a recover
 * leg toward it there carries its unit no more, but this seat's own, and
 * no sweep says it again the INITIAL and unit of an exchange leg, or of
 * this seat's value where the subset left it out; and
 * with nothing live here, a seat that has not named this seat's newest
 * record is said its description, again an abandon on, or past the last
 * link a tick on, until it does or the end is run: a seat with nothing
 * to say, back on an idle chain, launches on it.  A seat
 * behind the oldest record is beyond the retention: partitioned until
 * the operator intervenes.
 *
 * THE FIGURE, in Bracha's form: one seat, rows of in / condition / out.
 * Every out is on this seat's own state or on one received row.  No row
 * waits on a named seat or reads absence.
 *
 *   The chain seat (by seat p).  n seats, t faulty, n > 3t.
 *   Positions named by the chain: the genesis, then each fold's link;
 *   L live positions, those whose machines run here; a retention of M
 *   bytes of records.
 *   State: C, the chain's head here, the name of the next position.
 *          Per live position, by name: the ACS seat; a leg (X, p) per
 *          member X whose unit p holds, each recording its holders;
 *          a recipient of s's recover leg of X, opened by its INITIAL.
 *          Per record, the positions that left the live window, the
 *          newest over the oldest, by name: the subset, every member's
 *          agreed value, the book at the launch, the units p held of
 *          the members, p's own distribution; and p's recover legs
 *          toward the seats whose rows named it, and the recipients of
 *          the recover legs toward p.
 *          Rows held under names p has not minted, by sender and
 *          shape, L + 1 names of each.
 *          Per seat s: the high water of its signing offset; what s's
 *          rows cost or broke here, and the tick
 *          its rows last landed in each window (acSeatCounters):
 *          each a count under a name, the in-tag sender or the signer,
 *          never a finding about the seat.
 *
 *   in                      condition                        out
 *   -------------------------------------------------------------------------
 *   go                      --                               launch ACS(genesis) with
 *                                                            proposal: (initial, v)
 *                                                            and the unit to all
 *   available; row under    the newest position folded       launch ACS(C) with the
 *   C from s; a row under a here                             proposal: the caller's
 *   name not minted here,                                    message asked, or the noop
 *   arrived since the last
 *   launch
 *   ACS(a) SUBSET           --                               COMPLETE(a)
 *   ACS(a) ABANDON          a unfolded here                  p's value broadcast
 *                                                            alone, a Figure 1, till
 *                                                            a folds here
 *   S's recover leg's       a live here, no subset, T        COMPLETE(a) on that
 *   description under a     held alike from distinct S       description: DISCOVER
 *   row under a from s      a live here                      feed its machine
 *   row of a's agreement    a live here, its agreement       start p's recover legs
 *   from s, no later        let go                           toward s, once; holding
 *   position named by s                                      nothing for s: its
 *                                                            description alone
 *   recover row under a     a recorded here                  feed its machine; an
 *   from s                                                   INITIAL opens one
 *   other row under a       a recorded here                  no recover leg of p's
 *   from s                                                   toward s running: start
 *                                                            them; a unit part of a
 *                                                            member a's record keeps:
 *                                                            placed there; holding
 *                                                            nothing for s: its
 *                                                            description alone
 *   row under a from s      a neither live nor recorded      hold, L + 1 names of the
 *                                                            shape per s, till a is
 *                                                            minted here
 *   sweep                   --                               every machine's re-sends
 *                                                            to its non-holders; count
 *   tick, the first past a  nothing live here; s has named   the newest record's
 *   leaving, and an         no position so new as the        description alone, to s
 *   abandon on; past the    newest record
 *   last link's each tick,
 *   till the end is run
 *
 *   COMPLETE(a): fold a from the sign parts held under the agreed
 *   values: C := commit-hash(C || subset || every member's hash); launch a leg (X, p) for
 *   every member X whose unit is held under the value accepted here:
 *   (initial, apex) and the unit to all, to X the INITIAL alone;
 *   assemble at T; report; if the caller has said it has a message, or
 *   a rotation left out is presented again, or a row under C is held,
 *   or a row under a name not minted here arrived since the last launch,
 *   or T seats' descriptions are held under one such name and one was
 *   said again since, or this fold was a DISCOVER's, launch ACS(C)
 *   under the keys as this fold left them, and read the rows held under
 *   C.  The oldest live
 *   position, folded with every machine abandoned, leaves the live
 *   window: the last pass, the reports, its record goes to the
 *   retention with the assembly of a member still under threshold
 *   or whose last pass this seat's memory refused, and the current step moves over the link it minted; a record the
 *   head overwrites steps the floor over its link, every member it
 *   kept reported by then: the launch gate holds the seat at a member
 *   unreported, so that record is the newest.
 *
 * The thresholds are the papers' and cryptoMule's: the subset is the
 * library's n - t; assembly is T, and so is DISCOVER, T descriptions
 * alike.  Nothing else counts anything but sweeps, and every machine's
 * count is the deployment's abandon.  A seat that folded has its legs
 * launched once to all and re-sent to the non-holders [Lemma 4 under
 * loss], each retired by the directed seat's own word, HOLDING, or, of
 * its INITIAL and unit, a later position named, or by its count; its
 * ACS seat re-sends on to the seats not recorded as having its rows the
 * same way.  A seat behind keeps its ACS seat: the
 * others' re-sends carry it to the same COMPLETE [Lemma 3, and the
 * agreement property of the BA]; where the others' machines are gone,
 * its rows start the others' recover legs toward it, from their records
 * or from the positions still live there,
 * and DISCOVER is its only COMPLETE.  A Byzantine seat can send any row
 * under any name: a seat that never says HOLDING costs every other seat
 * one re-send a sweep of what it is owed, for the abandon; a row under a
 * name not yet minted costs a held row, L + 1 names of each shape per
 * sender, which the figure holds anyway; one row under C, a class 0 row
 * with no payload will do, launches the next position here once the
 * newest has folded, whether or not its sender proposes there: a
 * position of N agreements with what this seat's caller gives when
 * asked as its input, its noop where it has nothing, a payload slot of
 * this seat's signing context spent on it, so a new context minted
 * every 2^s such positions -- which is exactly what any seat's message
 * costs every other seat, and a seat may propose at every fold
 * (launchOnRows counts them); a row naming a record this seat holds
 * starts this seat's recover legs toward its sender, point to point,
 * one a member, re-sent to that seat alone for the abandon, and its
 * next row after that starts them again: an abandon of re-sends to
 * itself a row, and no other seat pays, and rows naming records in turn,
 * oldest first, leave the older ones' legs this seat's own unit alone; a
 * row under a name this seat cannot place launches a position too, once
 * at its arrival, and the network needs no seat for that: a recording of
 * a row whose record the ring has let go still proves, the pair's secret
 * being the chain's, so it can keep an idle chain launching, and its ring
 * turning, as one faulty seat's proposals can; and a description of its own
 * costs a held hash, one per seat a position, and moves nothing short
 * of T alike, which t seats cannot make.  It moves no value, no subset
 * and no key.  The harness's arm (-b): one seat says HOLDING of
 * nothing, names its agreement rows at random and its own broadcast
 * after a record, and the cost is read in that seat's row of the table,
 * the sweeps' rows to it among them.
 * A seat returning from behind the live window pays its own way: it
 * proposes at every position it recovers, each complete elsewhere -- a
 * slot of its context a position, its noop or what its caller gives
 * when asked, or a proposal presented again, a rotation or the caller's
 * same bytes -- and sends the N - 1 units of it to seats that fold
 * nothing on them, a position a round trip for the length of its gap.
 * Outside the figure: more than t seats silent at once, and a seat
 * behind the oldest record, both the operator's.
 *
 * THE ROTATION AND THE SIGNING BUDGET.  A signing context has 2^s
 * one-time slots: slot 0 signs its successor's public key and nothing
 * else, the rest sign payloads, one an instance.  A seat makes one
 * proposal an instance, in this order: a rotation the last subset left
 * out, presented again, the same value under the same signature, slot 0
 * being one-time (a noop left out is let go instead, since agreeing it
 * would buy nothing, and a payload left out is kept, presented again
 * only where the caller, asked, gives the same bytes); else, its
 * context spent, the SWITCH to the successor its agreed rotation
 * installed; else, its context's rotation not yet made, the ROTATION --
 * a successor context is generated and the hash of the seat's key, slot
 * 0 and the successor's is the value of the seat's distribute Fig 1,
 * one sign sidecar beside it [successor key][signature at slot 0], the
 * same bytes to every seat, with no blob, no shards, no masks and no
 * data sidecar;
 * else the caller asked (propose): the same bytes as the payload kept,
 * that payload presented again at its slot; nothing, the NOOP -- the
 * hash of its key and that slot is the value, one sign sidecar beside
 * it [signature at the next payload slot], the signature alone: the
 * slot is spent, so the context's clock keeps its instance cadence;
 * else a payload at the next slot, the value its apex, two sidecars
 * beside it.  So instance 1 is every seat's rotation, and a context of
 * 2^s slots lasts 2^s instances.  EVERY VALUE COMMITS ITS SIGNER AND
 * ITS SLOT [cryptoMule README, Message attribution]: the preimage
 * starts with the signing context's key and the slot the signature
 * yields, then what the sidecar carries -- for a payload orig_hash and
 * the two roots, for a rotation the successor key, for a noop nothing,
 * and for a rotation or a noop carrying the caller's end the end's byte
 * last -- so one value is one signing at one slot, whoever carries it.
 * A sign sidecar is parsed by its SHAPE, never by a mode: exactly
 * SigLen is a noop; exactly SignSz + SigLen a rotation, the successor
 * key; either one byte longer, the end's byte last, the same carrying
 * the end; exactly a payload's fixed part a payload, the signed header;
 * anything else refused, and a shape at the other kind's slot refused,
 * 0 being the rotation's and no other's.  A rotation's successor is
 * installed from the held sidecar, never read off the value.  A
 * rotation or a noop rides as a payload does -- its Fig 1, its ACCEPT
 * as Q(X), its legs at SUBSET, where any holder forwards the same bytes
 * -- and is assembled at ONE verified sidecar, or at none.  Every seat
 * keeps a BOOK: X's key, dealt, and the successor X's agreed rotation
 * installed.  An instance takes both as its ROOTS at its launch, and a
 * signature of X in it must extract to one of them; under the
 * successor, X has switched.  The book moves only at the FOLD, the
 * agreement, so at the same instance at every seat: a member signed
 * under its successor is PROMOTED, a rotation member's successor
 * INSTALLED, a noop member moves nothing.  The link is over the subset
 * and every member's hash as the chain's report carries it, the subset
 * since two members may say the same bytes, a payload's message hash, a
 * rotation's or a noop's value: every fold mints one, since the link is
 * the next position's name, and the mask keys step on every link;
 * identity advances on rotations, in the book.
 * The value the ACS agrees is a hash alone, the same shape for a
 * payload's apex, the hash of a rotation's key, slot and successor and
 * the hash of a key and slot: what a hash IS, the sign part a seat
 * validated for it says, by its format, never the value or a tag.
 * Accepting a value is holding that sign part (the beside flag) or
 * being carried to the accept by the others' readies, so at the fold,
 * once a sign part under every member's value has landed, by the dealer
 * or by a leg, each member's kind, the context that signed it and, for
 * a payload, the message hash in its signed header are here, and the
 * fold reads them from the held sign parts.
 *
 * THE SHAPE, from one seat.  Each seat's proposal is the value it
 * broadcasts inside Agreement[Q], and Q(j) is the seat's accept of j's.
 *
 *   distribute   the ACS seat's value broadcast of X, round 0 of (X, X):
 *                v = X's apex, the hash of X's key, slot and successor
 *                or the hash of X's key and slot, a hash alone, and X's
 *                unit to this seat as the message beside X's
 *                (initial, v), in
 *                sidecars: the SIGN part -- for a payload the signed
 *                header, the signature, the masked [seed][share] and
 *                both proofs, one fixed size; for a rotation
 *                [key][signature], for a noop [signature], shorter --
 *                and, for a payload only, the DATA part -- the clear
 *                shard alone, the one shard-sized message.  The three
 *                messages arrive in any order and are stashed.  That
 *                something rides beside is declared to the library at
 *                Init, for the ACS seat's value broadcasts and for
 *                every leg, since it cannot be inferred from arrival.
 *                The library holds the first (initial, v) from X
 *                whenever it lands; the seat holds the sign part of X
 *                that passes receive's gates under that v -- the first
 *                to pass while no v is held yet, a part under the v
 *                replacing one held under another apex, a part not
 *                under the v refused -- and the shard that verifies
 *                under its root, in either order (a shard ahead of its
 *                sign is stashed unjudged), and feeds BESIDE once it
 *                holds what the sign part's format announced.  A shard
 *                that fails its root is refused, the sign kept for the
 *                re-send.  Once X's value is agreed here that value alone
 *                judges a unit of X, whatever (initial, v) this seat
 *                holds: under it the unit is held and exchanged, since
 *                under unbounded latency any valid unit may be the only
 *                piece that can form T at another seat.  X's accept here is
 *                Q(X) = 1, inside the library.  The gate is step 1's
 *                initial enabling alone: a seat does not echo X's
 *                (initial, v) without validating the unit beside it,
 *                and the figure's other two ways in, enough echoes or
 *                readies from the others, run as printed.  So a seat X
 *                never dealt to, or dealt a unit that fails its gates,
 *                is carried to the same accept by the others (Lemma 3,
 *                Theorem 1 as printed), holds X's value and no unit,
 *                initiates no leg for X, and takes X's signed header
 *                and X's parts from the exchange; a seat X dealt
 *                another value's (initial, v) beside a unit under the
 *                value agreed echoes nothing of it, and holds it and
 *                leads its leg once the value is agreed here.
 *   agreement    one bkr94acs seat an instance, values of CommitSz
 *                bytes, beside 1 (a value's (initial, v) waits for its
 *                unit; nothing rides beside a BA broadcast), 85 phases
 *                of three rounds, the byte, the patience the tick
 *                derives (acDerive), and no abandon count: it runs
 *                until its subset is had, the round ceiling its one
 *                exit before that, and this seat lets it go at the
 *                deployment's abandon once it has the subset.  Let go
 *                with the position unfolded, its own value broadcast
 *                runs on alone, a Figure 1 of the same (initial, v)
 *                under the same tag with the same unit beside it,
 *                started again at its count while the position is
 *                unfolded here.
 *                The coin is the caller's randomness (acCb.random),
 *                local to the seat.  SUBSET
 *                comes with every member's value accepted here.
 *                A pass: for every live instance whose agreement is due,
 *                bkr94acsSweep until it returns 0, and one BRACHA87_SWEEP to each of its value
 *                broadcasts alone, recover legs and exchange legs whose
 *                cadence from its making or last sweep has come, a tick
 *                for the first two, legTickMs for the third, and to
 *                those of every record.
 *                A tick starts a pass; one that falls due inside a pass
 *                starts the next when this one ends, so the seat's tick
 *                count is its ticks' passes.  An agreement is due a
 *                tick past its launch, what it says then answered only
 *                once the seats have taken the units beside the value
 *                broadcasts, then a base tick past its last sweep until
 *                its subset is held, and a tick past it after: the base
 *                tick holds a round's broadcast with no fault, to its
 *                last ACCEPTED (acDerive).  A sweep re-sends no row
 *                of a broadcast one of whose rows was first said
 *                since the agreement's sweep before it began, so a
 *                row goes again no sooner than a base tick past the
 *                newest first saying in its broadcast, when what
 *                would retire it has had its time to come, its own
 *                send the round's and no backlog before it.  Between
 *                two ticks a pass goes to the agreements due alone.
 *                No sweep says again what the framer still holds for
 *                that seat, whatever its class.
 *                This seat's (initial, v) of its value, the
 *                one send of an agreement a unit rides beside, goes to
 *                a seat again no sooner than a tick past its last
 *                saying there, within INIT_SWEEPS sweeps, or, where
 *                the framer had more than the tick's own send to say
 *                before it, than the rest of a tick past its leaving,
 *                and, where the subset left the value out, at no sweep
 *                to a seat that has named a later position; and step 2's
 *                patience is in that many for each of its own: the
 *                library sweeps at one cadence and knows nothing of
 *                the unit.
 *   exchange     at SUBSET: for every member X and every S != X one
 *                standalone leg Fig 1 (X, S), initiator S, all started
 *                at that instant, with the deployment's abandon for its
 *                count: a leg re-sends to the seats not recorded as
 *                HOLDING until then, its INITIAL and unit to none that
 *                has named a later position, swept at the legs'
 *                cadence, a leg tick from its making and from its last
 *                sweep, its unit
 *                as a value broadcast's, from its leaving: one
 *                exchange, its sends and its crossings to the last
 *                ACCEPTED, where a recover leg's, one unit and a
 *                description to one seat, lies inside a tick.
 *                This seat initiates (X, self) only holding X's unit
 *                under the value this seat accepted for X: v = that
 *                value's apex, and the unit re-masked for each recipient
 *                in the EXCH domain beside its INITIAL, the same
 *                sidecars, gated at the recipient as the distribute unit
 *                is.  HOLDING on a leg means the unit held.  X gets the
 *                INITIAL alone, since it dealt the unit and holds it,
 *                and feeds its own BESIDE under its own apex.  An
 *                exchange unit is verified and held whenever it lands,
 *                SUBSET or not; a row under a name this seat has not
 *                minted is one received at a previous step: held, and
 *                read as an arrival when the position launches, one a
 *                call, as acInput takes one datagram, so the caller
 *                reads its socket between them.
 *   assemble     X from the parts held under the agreed hash, once this
 *                seat's ACS is COMPLETE with X in the subset, and not
 *                before: parts can land first, from faster seats' legs,
 *                and nothing acts on them until then.  A rotation or a
 *                noop is whole in any one sign part held under its
 *                value.  A payload's pool is a share from every held
 *                sign part and a shard from every held shard, the own
 *                unit's among them, in arrival order; at T of each it
 *                is SEARCHED and, after PASS, re-encoded, as
 *                cryptoMule's assemble does [cryptoMule assemble.c],
 *                the search run at every arrival.  The commitment is
 *                reported consistent or
 *                not, with every leaf held by then named off the
 *                re-encode, and an inconsistent one is no seat's
 *                message: which seats reproduce the hash is which
 *                leaves reach them, so none delivers it.  No message is
 *                reported too, each its own word: every subset tried
 *                at threshold (exhausted: no subset reproduces the
 *                hash), or the try budget spent at threshold (shown
 *                nothing either way).  Every member without a verdict
 *                has the search's last pass over what is held as the
 *                position leaves the live window.  A member under
 *                threshold then keeps its assembly with the record,
 *                which places a part of it still landing, a message
 *                received all the same [Bracha87 Section 3: "including
 *                those received at previous steps"]; nothing is sent
 *                for it.  Reaching threshold there with no message
 *                found, it waits an abandon past its last new part,
 *                then has the last pass the position leaving would
 *                have given it.  A last pass this seat's memory
 *                refuses is kept the same way, the pass taken again at
 *                every tick.  Such a member's report waits for what it
 *                lacks, and the launch gate waits on the report, so
 *                its record stays the newest and no room the retention
 *                makes lets it go: slow, not stopped.  Self holds its
 *                own message by construction.
 *   the fold     once SUBSET is held, every member's value is the ACS's
 *                for it, and the sign part held under it says the
 *                member's kind and context and, for a payload, the
 *                message hash.  The chain's head, the subset and every
 *                member's hash in subset order -- a payload's message hash, a
 *                rotation's or a noop's value, the report's hash column
 *                -- hash into one link, the new head, which is the next
 *                position's name, and every pair's mask key for the
 *                positions after it is HKDF(key, link || 'R').  As in
 *                cryptoMule [cryptoMule README, Forward secrecy], the
 *                chain folds message hashes, never apexes, and one
 *                instance's whole flow runs under one mask step.  The
 *                seat holds TWO keys per pair, as cryptoMule's
 *                keystate holds its current step and its retention
 *                floor: the CURRENT
 *                STEP, the oldest live position's, from which any live
 *                position's is walked forward over the links of the
 *                positions before it, and the FLOOR, the oldest
 *                record's, from which a record's is walked over the
 *                records before it when its machines run; each walked at
 *                first use and held with its position until it is let
 *                go.  When a position leaves the live window
 *                the current step moves over the link it minted; when
 *                its record leaves the retention the floor does, and
 *                the masks under the key before that step cannot be
 *                made here again.
 *   the reports  two kinds, both in MESSAGE hashes, as the messages
 *                flow.  The chain's, once an instance, at the fold,
 *                which is ACS COMPLETE: the chain hash before the
 *                instance, every member's hash -- a payload's message
 *                hash, a rotation's or a noop's value -- and the chain
 *                hash after it.  The messages', once a member, at that
 *                member's verdict here, the message at its PASS,
 *                judged over every leaf held by then, or why none: the
 *                chain hash before the instance, the member's hash, and
 *                the message or why none -- never held for the others,
 *                since some come only by recovery.
 *   the end      the live window: a position folded here leaves it once
 *                every machine of it has reached its count, and what its
 *                legs carried goes to the retention as its record, which
 *                the newest record overwrites in its turn.  Nothing of a
 *                position is let go on account of what the other seats
 *                say or do not say: the counts, the deployment's, and
 *                then memory alone, by age alone, the retention's.
 *                Memory refused stops nothing: a row is refused and its
 *                sender's sweep brings it again (rowMem); a step of this
 *                seat's own -- a launch, a leg, a record -- spends
 *                nothing and waits for the seat's next call (ownMem),
 *                and a search for the next tick (asmAlloc).
 *                Before it leaves, every member without a verdict gets
 *                the search's last pass and its report, but one under
 *                threshold, whose assembly goes with the record and
 *                whose report waits for its parts.
 *   behind       an ACS seat not yet complete while the others folded
 *                is behind, and the seat cannot tell by how much.
 *                Receiving noise, it does nothing new: the same seat
 *                re-sends what it owes, its own value broadcast among
 *                it, under the same tags, on the figure's own cadence,
 *                until its count; and the others' ACS seats there, live
 *                until theirs, re-send what it has not acknowledged,
 *                which carries it to the same
 *                subset [Lemma 3; the BA's agreement].  Its agreement
 *                there runs until it has the subset, never abandoned
 *                before it and never started again: a fresh one would
 *                say again under the same tags what it may have said
 *                otherwise before.  Nothing is launched after an
 *                unfolded instance.
 *   returning    a seat behind the others' live windows has their
 *                machines gone for its position; its own machines
 *                there re-send at every sweep, and each of its rows
 *                lands at a seat holding the position's record as
 *                evidence there, which starts that seat's recover legs
 *                toward it where none runs: point to point, one a
 *                member whose unit that seat holds, each INITIAL, unit
 *                and description re-sent to it alone until its HOLDING,
 *                a later position named or the abandon, and started
 *                again by its next row naming the record.  The agreements are never started
 *                again and nothing re-runs an agreement: the returning
 *                seat's own agreement there may never complete, and it
 *                does not need to.  It DISCOVERs the subset from T
 *                seats' descriptions alike, one of them a
 *                correct seat's, holds a sign part under every member's
 *                value and the units to assemble from, folds, mints the
 *                next name, launches the next on its caller's word, a
 *                rotation presented again, or the rows it holds under
 *                that name, and so walks a
 *                position a round trip; its own legs there, launched
 *                late, land at seats that let the position go as rows
 *                naming a record, which hold nothing for them, so their
 *                echoes and readies re-send to those seats for their
 *                count, and their INITIALs and units to those of them
 *                that have named no later position.  The others,
 *                meanwhile, wait their patience on it at every round,
 *                since it is silent at their positions, and that slows
 *                the frontier to about the returning seat's pace: it is
 *                what lets the seat behind catch up at all, and no
 *                evidence a seat has may skip it, a seat coming back
 *                looking like one merely slow.
 *                What closes the gap is the returning seat's side: a
 *                position it DISCOVERs waits no patience at all, and
 *                at positions whose machines still run at the others,
 *                their re-sends take over.  A seat whose head
 *                position folded with every holder recorded, nothing
 *                pending, and the position after it gone from the
 *                others' windows before any row of it arrived says
 *                nothing of its own; the others' live rows, under
 *                names it has not minted, are its reason to launch the
 *                next position, whose rows then start the others'
 *                recover legs toward it, from their records or from
 *                the positions still live there.  A member
 *                still under threshold when its position leaves this
 *                seat's window has its record place what still lands,
 *                and its report, and this seat's next launch, wait for
 *                it.
 *                Participating, returning, partitioned:
 *                the three windows, and the third is the operator's to
 *                see, from the chain the reports publish, since a row
 *                under a name a seat has neither minted nor kept is one
 *                it cannot place.  The three windows are nothing else.
 *
 * THE CRYPTOGRAPHY is cryptoMule's construction [cryptoMule cm.h, the
 * head comment; the why, cryptoMule README], made natively over the
 * sibling primitives (rsec/rsecMk, sss/sssMk, mls, huf, the hash repos'
 * HMAC and HKDF) with the caller's hash suites (acHash).  Here:
 *   distribute  the apex is the v of X's value broadcast, not a message
 *               of its own, and the unit to j is two messages: the sign
 *               part -- the signed header, the signature, [seed][share_j]
 *               masked under PSK(X, j) in the DIST domain and both
 *               Merkle proofs -- and the data part, the clear shard_j.
 *               A rotation's one message: [successor key][signature over
 *               the sign hash of commit-hash(key || slot || successor
 *               key)]; a noop's: [signature over the sign hash of
 *               commit-hash(key || slot)]; carrying the end, either with
 *               the end's byte after it and last in the preimage.  Every
 *               value is the commit hash, and every signature signs the
 *               value's sign hash.
 *   receive     the sign part, gate by gate (AC_UNIT_*): its length, by
 *               shape, which says the kind (LEN); the value recomputed
 *               under each of X's keys in the book in turn and the
 *               signature extracting it to that same key, at the kind's
 *               slot (SIG); for a payload, unmasked, the share's leaf
 *               under the code points its seed derives against
 *               sssmk_root (SSS).  The data part, once the sign part is
 *               held: the shard against rsecmk_root at its own length
 *               (RSEC).  The order and the reasons are cryptoMule's
 *               [cryptoMule receive.c], ahead of them one of this
 *               file's: a sign part whose value, recomputed, cannot be
 *               the one it must be is refused unchecked.  A part that
 *               fails a gate is counted by the gate and not held.  A
 *               verified sign part not under the (initial, v) the
 *               instance holds is refused, a part held or not; one
 *               under it replaces a part held under another apex; with
 *               no v held yet the first stays.  A unit held is what the
 *               sign part's format announced, and nothing is acted on
 *               until this seat's ACS is COMPLETE with X in the subset.
 *   exchange    the held unit forwarded: the same header, signature,
 *               shard and proofs, [seed][share] re-masked under
 *               PSK(S, j) in the EXCH domain; verified at j by the same
 *               gates, the leaf now S's.
 *
 * THE WIRE.  Neither library sends anything of its own: the seat's only
 * wire actions are the INITIAL, ECHO, READY and BESIDE of a Fig 1
 * instance.  The RSEC tag is this file's, 5 bytes and a commit hash
 * (37 at sha256, 21 at rmd128):
 *
 *   [byte][ba][round][initiator][sender][name]
 *
 *   byte bits 0-1  INITIAL / ECHO / READY / BESIDE (BRACHA87_*)
 *   byte bits 2-3  class 0: the BA value, BKR94ACS_V0..D1; classes 1
 *                  to 3: bit 2 on a READY, the sender holds the
 *                  initiator's (initial, v) and what rode beside it
 *                  (BRACHA87_ANN_HOLDING); on a BESIDE the part: 0 the
 *                  sign, 1 the data, and on class 3 alone 2 the
 *                  description; 0 otherwise
 *   byte bits 4-5  the class: 0 an ACS row (ba, q, k >= 1), 1 the ACS
 *                  value broadcast of X (round 0 of (X, X)), 2 the leg
 *                  (X, S), 3 the recover leg (X, S) to the returner R
 *   byte bits 6-7  the annotations the instance frames
 *                  (BRACHA87_ANN_*): on a READY, bit 6 the sender has
 *                  accepted, bit 7 the sender holds the recipient's
 *                  accept; on an ECHO, bit 6 the sender holds the
 *                  initiator's (initial, v) and what rode beside it,
 *                  bit 7 0; 0 on INITIAL and BESIDE.  A class 0 READY
 *                  has no room for HOLDING; its ECHO carries it
 *   ba             the agreement: ba / X
 *   round          k, 1..3 x phases / 0 / 0 / R
 *   initiator      q / X / S / S
 *   sender         from: the sender byte the message's HMAC is verified
 *                  under, never the source address
 *   name           the position's name: the chain hash before it, the
 *                  commit role's width
 *   payload        none on a class 0 row; v (the commit width) on INITIAL, ECHO
 *                  and READY of classes 1 to 3; on BESIDE one part of
 *                  the unit, from X on class 1, from S on classes 2 and
 *                  3, or on class 3 the position's description: the
 *                  subset's bitmap, then every member's agreed value in
 *                  seat order
 *
 * The BA value is in the tag, not a payload: the value is part of the
 * message's identity, so a BPR re-send is the same bytes under the same
 * tag and the framer complements one reassembly.  A READY's two bits
 * are in the tag too, so a re-send whose bits moved is a new message to
 * the framer, delivered whole, not a late fragment of the old one.  The
 * name is under the message's MAC because the mac mesh is static, and it
 * is the sender's word, unsigned: a lie in it misroutes the liar's own
 * row into a machine where the figure counts that sender once.  It is
 * the chain hash and not a number because a number is a counter with a
 * wrap and the chain has no bounded length, and not a byte of one
 * because a byte names a position only within a window of its period
 * and needs that window to place it.  cryptoMule carries no link, a
 * holder of the previous link recomputing it from the fold [cryptoMule
 * README, The wire at its minimum]; here several positions are live at
 * once and a seat must route a row before it can recompute anything, so
 * the link rides, public as the chain the reports publish.  Refused
 * from the tag alone, ahead of any Input and counted: bits 6-7 set on
 * INITIAL or BESIDE, or bit 7 on ECHO, or bit 2 on an INITIAL or ECHO
 * of classes 1 to 3; class 0 needs round 1..3 x phases, initiator and
 * sender below n, no payload, and its INITIAL from the initiator; class
 * 1 needs round 0, initiator == ba, INITIAL and BESIDE from X only;
 * class 2 needs round 0, initiator != ba, INITIAL and BESIDE from S
 * only, and a unit's part not to its dealer; class 3 needs S and R
 * distinct and below n, the row between them and this seat one of them,
 * ba != R, INITIAL and BESIDE from S only, and a description of a
 * bitmap and up to N values.  A recover leg's two processes are S, 0,
 * and R, 1: n = 2, t = 0.
 *
 * The transport: the caller's UDP socket, one a seat, and the RSEC
 * framer (rsecFrm.h) driven by the seat's pass, with its halfsiphash
 * DoS gate on each datagram, and past it cryptoMule's authenticated
 * channel on each message [cryptoMule README, An authenticated channel]:
 * the kdf hash's HMAC under the pairwise secret of the in-tag sender,
 * over the tag and the payload, run only where the machine the tag names
 * would record what it carries.  Both are keyed by slices of one dealt
 * pairwise secret whose third slice is the mask key.  UDP has no back pressure: the deployment states the bandwidth a
 * seat sends, the bwLimit parameter, and the framer paces every
 * message's shards to it.  The caller owns the wire, and a datagram the
 * kernel drops is loss like any other.  The operator deals the secrets
 * and the addresses through the caller (acDeal); each seat mints its
 * own MLS context and publishes only its public key (acPub).  Nothing
 * is ever on disk.
 *
 * Decomposition: one seat, driven by its caller's loop -- acInput for
 * each datagram that arrives, acWork for the pass -- with its own
 * framers, ACS seat, n distribute instances and its legs, its own row
 * of the mesh, MLS context, blob and retention; self is a recipient
 * like any other, by a local hand-back.  Nothing the seat says is sent
 * where it fires: a step's send is marked owed on its instance, a sweep
 * pass is a cursor over the instances, and the pass holds one message,
 * and one report, at a time.  The held message goes to the framer
 * first, so no flood of arrivals keeps the seat from talking; while the
 * framer's table is full the seat reads, so it hears through whatever
 * it has to say.  What is waiting for the wire is state on the
 * instances, the framer's table and the one sweep step in hand, bounded
 * by them; only the hand-backs to self are queued.  The END is the
 * caller's word to the chain, not to the seat: from acEnd on, every
 * value the seat signs carries it, and the chain ends at the first fold
 * whose subset holds more than t members carrying it, the same position
 * and final hash at every correct seat that folds it; nothing launches
 * after it, and the seat runs its end -- the last link to its count and
 * every member of it reported, then its record carrying a seat behind
 * for an abandon -- and goes quiet of its own accord.  acQuiet is the
 * caller's local stop: nothing more said, the framer drained at its
 * pace, a silence to the others.
 */

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#ifdef AC_TEST
#include <assert.h>
#endif
#include "huf.h"
#include "sss.h"
#include "sssMk.h"
#include "rsec.h"
#include "rsecMk.h"
#include "mls.h"
#include "bracha87Fig1.h"
#include "bkr94acs.h"
#include "halfsiphash.h"
#include "rsecFrm.h"
#include "ac.h"
#include "acTest.h"

/* ac.h names the said counters' kinds for callers that never read the
 * agreement library's header: they are its kinds, or this fails to
 * compile */
typedef char acKindsAreBracha87[AC_KIND_INITIAL == BRACHA87_INITIAL && AC_KIND_ECHO == BRACHA87_ECHO
                              && AC_KIND_READY == BRACHA87_READY && AC_KIND_BESIDE == BRACHA87_BESIDE ? 1 : -1];

#define DEF_PHASES    85         /* the byte's all: the coin is each seat's
                                  * own, so a split BA ends a phase only when
                                  * the honest coins agree by chance, and the
                                  * ceiling is paid in seats, never in phases */

/*
 * The one-way crossings a cadence charges delayMs for (acDerive): those
 * of one Figure 1 broadcast, from its INITIAL to the last arrival after
 * which no sweep of it re-sends anything, with no fault [the ABAP
 * README; bracha87Fig1.dtc]: the INITIAL, the ECHOes, the READYs a seat
 * accepts on, and the last ACCEPTED: at t > 0 the answer the accept
 * sends; at t = 0 the others' READYs, which carry no ACCEPTED since the
 * talk frames a step's READY before its hand-back is fed, and the
 * replies they draw.  And one more, the crossing by which another seat
 * may begin after this one.  A value's broadcast: seats need not launch
 * together, and one with nothing to propose (no acAvailable, nothing
 * pending, no end) launches a position on the first row of it another
 * seat's launch sends.  A round's, or an exchange leg's: a seat accepts
 * a broadcast on 2t + 1 READYs already sent, which reach every other
 * seat within a crossing, so every seat accepts each broadcast, turns
 * each round and comes to SUBSET within a crossing of any other.
 */
#define X_LAUNCH    1                    /* another seat's launch to this seat's, on its row */
#define X_QUIET     4                    /* to the last ACCEPTED: an accept and its
                                          * answer, at t = 0 the READY and its reply */
#define K_VAL       (X_LAUNCH + X_QUIET)     /* 5, a value's broadcast */
#define X_SPREAD    1                    /* another seat's SUBSET to this seat's */
#define K_LEG       (X_SPREAD + X_QUIET)     /* 5, a round's or a leg's */

/*
 * The construction's constants, with the hash roles chosen at run time
 * (-H, -k): the COMMIT role (the apex, orig_hash, both Merkle trees,
 * the link) and the SIGN role (the MLS signature and public key, and
 * the apex's sign hash, the digest a key signs) need a power-of-two
 * width, which MLS and the Merkle plugs address by its exponent; the
 * KDF role (keystream, mask, geometry) and the wire MAC do not.  The
 * mask domains keep a payload's distribute and exchange keystreams
 * apart on one key step.
 */
#define VALMATCH(v, d) (!memcmp((v), (d)->apex, CommitSz))
#define KEY_LEN    32                    /* keystream key K == share length */
#define SEED_LEN   16                    /* the hidden geometry seed */
#define MVAL_LEN   (SEED_LEN + KEY_LEN)  /* [seed][share], masked as one */
#define DOM_DIST   'D'
#define DOM_EXCH   'X'
#define DOM_KEY    'K'
#define DOM_GEO    'G'
#define DOM_RAT    'R'
#define END_MARK   'E'                   /* a value carrying the end: its byte,
                                          * last in its preimage and its shape */
#define KDF_MAX    (255 * AC_HASH_MAX)   /* one HKDF call's ceiling, at the
                                          * widest suite; KdfMax is the run's */

/*
 * The dealt pairwise secret, one per unordered pair, carved into three
 * slices no third seat holds: the message HMAC key, the DoS gate key,
 * and the mask IKM both phases key on.
 */
#define PSK_HMAC_SIZE 64
#define PSK_HASH_SIZE HALFSIPHASH_KEY_SZ
#define PSK_MASK_SIZE 64
#define PSK_HMAC_OFF  0
#define PSK_HASH_OFF  PSK_HMAC_SIZE
#define PSK_MASK_OFF  (PSK_HMAC_SIZE + PSK_HASH_SIZE)
#define PSK_SIZE      (PSK_MASK_OFF + PSK_MASK_SIZE)
typedef char acPskSized[PSK_SIZE == AC_PSK ? 1 : -1];  /* the header's number is this one */

#define GATE_SIZE  HALFSIPHASH_HSH_SZ    /* datagram GATE: halfsiphash */
#define PROOF_MAX  (8 * AC_HASH_MAX)     /* a proof at R <= 255 leaves: 8 levels;
                                          * acDerive checks the size functions against it */

/* the BRACHA87_ANN_* bits a tag byte carries, by class and kind: a
 * READY's two in bits 6-7 and, outside class 0, HOLDING in bit 2; an
 * ECHO's HOLDING in bit 6 */
#define AC_TAG_TO_ANN(b) (AC_TAG_KIND(b) == BRACHA87_READY \
  ? (AC_TAG_ANN(b) | (AC_TAG_CLASS(b) && (AC_TAG_VALUE(b) & 1) ? BRACHA87_ANN_HOLDING : 0)) \
  : AC_TAG_KIND(b) == BRACHA87_ECHO && (AC_TAG_ANN(b) & 1) ? BRACHA87_ANN_HOLDING : 0)
#define HOLDS(st) (((st) & (BRACHA87_F1_INITIAL | BRACHA87_F1_BESIDE)) == (BRACHA87_F1_INITIAL | BRACHA87_F1_BESIDE))

/* recipient j's leaf in X's distribution: the n-1 others in order */
#define LEAF(x, j) ((j) < (x) ? (j) : (j) - 1)
/* the exchange unit of X held at that leaf, in the N x (N - 1) table */
#define EXCH(in, x, leaf) ((in)->exch[(x) * (N - 1) + (leaf)])
/* the leg (x, s) in the N x N of them; then this seat's recover leg of
 * x to the returner r, and s's recover leg of x to this seat, N x N
 * each */
#define LEG(in, x, s)  ((in)->leg[(x) * N + (s)])
#define ROUT(in, x, r) ((in)->leg[N * N + (x) * N + (r)])
#define RIN(in, x, s)  ((in)->leg[2 * N * N + (x) * N + (s)])
/* a seat's process in a recover leg initiated by i: i is 0, the
 * returner 1 */
#define FIDX(seat, i)  ((seat) == (i) ? 0 : 1)
/* this seat's (initial, v) of X to r in the 2 x N x N of them: its value
 * broadcast's, X this seat, and its exchange legs', X another, then its
 * recover legs' */
#define UNIT_AT(cls, x, r) (((cls) == AC_CLS_RCV ? N * N : 0) + (x) * N + (r))

/* the search's one try budget per member, shares and shards together,
 * cryptoMule's (CM_SEARCH_TRIES, cm.h) */
#define SEARCH_TRIES  65536

/* what this seat has fed a leg's machine, one of three: nothing, its
 * INITIAL, or that and what rode beside it.  Nothing is no machine, or
 * one waiting on its initiator's INITIAL: the SUBSET makes every leg of
 * its members, and feeds only this seat's own.  The state is written
 * only past its machine's making, and every free of a machine takes the
 * state with it, so a state past nothing names a machine.  Nothing is
 * 0: a leg's table is calloc'd and a freed leg zeroed */
#define FED_NONE    0
#define FED_INITIAL 1
#define FED_BOTH    2

/* the egress framer's table, the messages it paces at once: a full one
 * keeps the send in hand held (heldPut) until a message's last shard is
 * Sent, which waits on this seat's own pace and socket alone, never on
 * a peer or a loss: it holds back this seat's own talk and loses
 * nothing.  The ingress table is the caller's above derive's floor
 * (acPar's igrTable) */
#define EGR_TABLE 256

/*
 * The parity table, every seat's alike, derived once (derive) and kept
 * in the seat: the parity shards m a train of k data shards leaves
 * with, by its tag's byte.  A part, and a train of k >= 2 under any
 * byte, reads its class's column, the value broadcasts' (and the
 * agreements', which carry none), the exchange legs' or the recover
 * legs'; a row of one shard, an INITIAL, ECHO or READY, its class's
 * and kind's.  The rest of the byte, the BA value, a part's name and
 * the annotations, never moves m, so a
 * READY whose bits moved, a new message to the framer, takes the parity
 * its first did
 */
#define PAR_TICK 0                       /* k - 1: classes 0 and 1 */
#define PAR_LEG  256                     /* k - 1: class 2 */
#define PAR_RCV  512                     /* k - 1: class 3 */
#define PAR_ROW  768                     /* by class and kind: a row of one shard */
#define PAR_SZ   780
#define PARITY(p, b, k) (AC_TAG_KIND(b) != AC_KIND_BESIDE && (k) == 1 \
  ? (p)[PAR_ROW + 3 * AC_TAG_CLASS(b) + AC_TAG_KIND(b)] \
  : (p)[(AC_TAG_CLASS(b) == AC_CLS_LEG ? PAR_LEG : AC_TAG_CLASS(b) == AC_CLS_RCV ? PAR_RCV : PAR_TICK) \
        + (k) - 1])

#define GET32(p)   (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET16(p)    (((unsigned int)(p)[0] << 8) | (p)[1])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)

/* the tag: the byte, the four bytes of Bracha's tag -- the agreement,
 * the round, the initiator, the sender -- and the position's name, the
 * chain hash before it (acTest.h) */
#define TagSz       (AC_TAG_SIZE(CommitSz))

/*
 * A record in the retention: what a position's machines start again
 * from, on a row naming it, for the seats that return: a re-send is the
 * same bytes [cryptoMule README, Forward secrecy].  Its length first (a
 * length of 0 is the retention wrapping to its start), its name and the
 * link it minted, the subset, the value this seat accepted for each
 * agreement, the book at the launch -- every member's contexts before
 * it, its key and the successor installed -- which verifies a part
 * landing for the position then, then a member for every member whose
 * sign part this seat held: the seat, its kind, 1 where it was signed
 * under the member's successor, the shard length, 0 where the shard was
 * not held, four hashes (the value, the message hash, both roots) and
 * the successor key, the signature, then for a payload the clear
 * [seed][share], both proofs and the shard -- for this seat's own,
 * every recipient's leaf, proofs and shard.  A sign part alone is a
 * share for a returning seat's search, as it is for the live one's.
 * A part of a member's distribution to this seat landing after the
 * record was written goes into the ring too: a newer copy of the
 * record, with it, at the head.  The first stays the position's place
 * in the ring's order, which the key floor steps in, and its
 * overwriting is the position's let-go; a copy's is its bytes alone.
 */
#define REC_LEN     0
#define REC_NUM     4                    /* this seat's count of the
                                          * position, the released report's */
#define REC_NAME  8
#define REC_LINK    (8 + CommitSz)
#define REC_MEMB    (8 + 2 * CommitSz)   /* two bytes: up to every seat */
#define REC_SUBSET  (10 + 2 * CommitSz)  /* BITS(N) */
#define REC_HASVAL  (REC_SUBSET + BITS(N))
#define REC_VALS    (REC_HASVAL + BITS(N))
#define REC_GEN     (REC_VALS + N * CommitSz)  /* N x 4: the book at the launch,
                                              * every member's contexts before it, */
#define REC_ROOT    (REC_GEN + 4 * N)        /* N x SignSz: its key, */
#define REC_ROOTN   (REC_ROOT + N * SignSz)  /* N x SignSz: its successor, */
#define REC_HASN    (REC_ROOTN + N * SignSz) /* BITS(N): where one was installed: what
                                              * verifies a part landing for the
                                              * position when its machines start again */
#define REC_COPY    (REC_HASN + BITS(N))     /* 0 the position's place in the
                                              * ring's order, 1 a newer copy */
#define REC_HDR     (REC_COPY + 1)
/* the description of a position: its subset's bitmap, then every
 * member's agreed value in seat order; at most this long */
#define DESC_MAX    (BITS(N) + N * CommitSz)
#define RM_SEAT     0
#define RM_KIND     1                     /* the kind, RM_END beside it */
#define RM_NEXT     2
#define RM_SHLEN    3
#define RM_APEX     7
#define RM_HDR      (7 + 4 * CommitSz + SignSz)  /* then the signature */
#define RM_END      0x80                  /* RM_KIND's bit: the value carries the end */
#define RM_LEAVES   ((N - 1) * (MVAL_LEN + 2 * PfSz))
/* a member's length past its header and signature */
#define RM_BODY(kind, own, shardLen) ((kind) ? 0 : (own) \
  ? RM_LEAVES + (N - 1) * (shardLen) : MVAL_LEN + 2 * PfSz + (shardLen))

/* the chain ended here, its last link gone from the live window an
 * abandon of the exchange legs' sweeps ago: no row starts a recover leg
 * of this seat's.  What carries a seat behind to the end is its rows
 * naming a record, and a seat behind at its exchange says them at the
 * legs' cadence */
#define END_SHUT(V)  ((V)->lastLink && (V)->lastGone && (V)->legTicks - (V)->lastGone >= Abandon)
#define MlsPlug      (V->mlsPlug)
#define SssPlug      (V->sssPlug)
#define RsecPlug     (V->rsecPlug)
/* what a key signs, and what a signature extracts under: the sign
 * role's hash of the commit-width value a into o, which it yields
 * [cryptoMule cmMlsSign, cmMlsVerify] */
#define SIGN_DG(a, o) (Sign->init(V->hCtx), Sign->update(V->hCtx, (a), CommitSz), \
                       Sign->final(V->hCtx, (o)), (o))


static const char *
kindName(
  unsigned char kind
){
  switch (kind) {
  case BRACHA87_INITIAL: return ("INITIAL");
  case BRACHA87_ECHO:    return ("ECHO");
  case BRACHA87_READY:   return ("READY");
  }
  return ("BESIDE");                    /* the kind is two bits */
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


/*------------------------------------------------------------------------*/
/*  The primitives, plugged.                                              */
/*------------------------------------------------------------------------*/

/* n bytes at p zeroed with volatile stores, which C requires be
 * performed: a memset before a free or a return may be deleted.  Every
 * object this seat declares or allocates that held key or message
 * material is zeroed so; nothing is promised of the copies a compiler
 * makes in registers, spill slots or temporaries */
static void
wipe(
  void *p
 ,unsigned long n
){
  volatile unsigned char *v;

  for (v = p; n; --n)
    *v++ = 0;
}

/* one commit-role hash over a buffer: 0, or -1 with o untouched where
 * the suite's context could not be allocated, this seat's memory; the
 * context, which held the buffer, cleared at the suite's final (ac.h) */
static int
hashBuf(
  const struct acPar *S
 ,const unsigned char *a
 ,unsigned int al
 ,unsigned char *o
){
  void *h;

  if (!(h = malloc(Commit->tsize())))
    return (-1);
  Commit->init(h);
  if (al)
    Commit->update(h, a, al);
  Commit->final(h, o);
  free(h);
  return (0);
}

static const unsigned char EndMark[1] = { END_MARK };

/* a value's commit-role hash [cryptoMule cmApex, cmApexRot]: the
 * signer's key, the signing offset four bytes big-endian, then up to
 * three buffers.  The value commits the offset as it commits the key,
 * so one value is one signing at one offset, whoever carries it */
static int
apexBuf(
  const struct acPar *S
 ,const unsigned char *k
 ,unsigned int off
 ,const unsigned char *b
 ,unsigned int bl
 ,const unsigned char *c
 ,unsigned int cl
 ,const unsigned char *d
 ,unsigned int dl
 ,unsigned char *o
){
  void *h;
  unsigned char ob[4];

  if (!(h = malloc(Commit->tsize())))
    return (-1);
  ob[0] = off >> 24;
  ob[1] = off >> 16;
  ob[2] = off >> 8;
  ob[3] = off;
  Commit->init(h);
  Commit->update(h, k, SignSz);
  Commit->update(h, ob, sizeof (ob));
  if (bl)
    Commit->update(h, b, bl);
  if (cl)
    Commit->update(h, c, cl);
  if (dl)
    Commit->update(h, d, dl);
  Commit->final(h, o);
  free(h);
  return (0);
}

/*
 * The trees: an AVL tree (Adelson-Velsky and Landis), balanced and
 * iterative over parent pointers, drawn from memDta's avl and made for
 * this seat's keys.  A node lies inside the entry it orders, a held row
 * or a record's index entry, so a tree allocates nothing of its own;
 * its key is a first byte, as the tree reads it, then the tree's length
 * of the entry's own bytes, then an arrival number.  A lookup and an
 * update are logarithmic in what is held whatever the keys, so no
 * sender's choice of names lengthens one past that and the L + 1 names
 * a shape holds.
 */
struct tnod {
  struct tnod *left;
  struct tnod *right;
  struct tnod *parent;
  const unsigned char *key;           /* the key's bytes after the first */
  void *own;                          /* the entry the node lies in */
  unsigned long seq;                  /* the key's last part: an arrival number, or 0 */
  unsigned char k0;                   /* the key's first byte, as the tree reads it */
  signed char bal;                    /* the left subtree's height less the right's */
};

struct tree {
  struct tnod *root;
  unsigned long len;                  /* the key's bytes after the first */
};

static int
tCmp(
  const struct tree *t
 ,const struct tnod *a
 ,const struct tnod *b
){
  int c;

  if (a->k0 != b->k0)
    return (a->k0 < b->k0 ? -1 : 1);
  if ((c = memcmp(a->key, b->key, t->len)))
    return (c);
  return (a->seq < b->seq ? -1 : a->seq > b->seq);
}

/*
 * Right rotation:
 *       y            x
 *      / \          / \
 *     x   C  ->    A   y
 *    / \              / \
 *   A   B            B   C
 */
static void
tRotR(
  struct tree *t
 ,struct tnod *y
){
  struct tnod *x;
  struct tnod *p;

  x = y->left;
  p = y->parent;
  y->left = x->right;
  if (x->right)
    x->right->parent = y;
  x->right = y;
  y->parent = x;
  x->parent = p;
  if (!p)
    t->root = x;
  else if (p->left == y)
    p->left = x;
  else
    p->right = x;
}

/*
 * Left rotation:
 *     x              y
 *    / \            / \
 *   A   y    ->    x   C
 *      / \        / \
 *     B   C      A   B
 */
static void
tRotL(
  struct tree *t
 ,struct tnod *x
){
  struct tnod *y;
  struct tnod *p;

  y = x->right;
  p = x->parent;
  x->right = y->left;
  if (y->left)
    y->left->parent = x;
  y->left = x;
  x->parent = y;
  y->parent = p;
  if (!p)
    t->root = y;
  else if (p->left == x)
    p->left = y;
  else
    p->right = y;
}

/* a node in, its key unique in the tree */
static void
tIns(
  struct tree *t
 ,struct tnod *new
){
  struct tnod *n;
  struct tnod *p;
  int c;

  c = 0;
  p = 0;
  for (n = t->root; n; n = c < 0 ? n->left : n->right) {
    c = tCmp(t, new, n);
    p = n;
  }
  new->left = new->right = 0;
  new->parent = p;
  new->bal = 0;
  if (!p) {
    t->root = new;
    return;
  }
  if (c < 0)
    p->left = new;
  else
    p->right = new;
  /* rebalance from the new node toward the root */
  n = new;
  while (p) {
    if (p->left == n)
      ++p->bal;
    else
      --p->bal;
    if (!p->bal)
      break;                            /* the subtree's height is unchanged */
    if (p->bal == 1 || p->bal == -1) {
      n = p;                            /* taller: on up */
      p = p->parent;
      continue;
    }
    if (p->bal == 2) {
      if (n->bal == -1) {               /* left-right */
        struct tnod *x;
        struct tnod *y;

        x = n;
        y = n->right;
        tRotL(t, x);
        tRotR(t, p);
        p->bal = y->bal == 1 ? -1 : 0;
        x->bal = y->bal == -1 ? 1 : 0;
        y->bal = 0;
      } else {                          /* left-left */
        tRotR(t, p);
        p->bal = n->bal = 0;
      }
    } else {
      if (n->bal == 1) {                /* right-left */
        struct tnod *x;
        struct tnod *y;

        x = n;
        y = n->left;
        tRotR(t, x);
        tRotL(t, p);
        p->bal = y->bal == -1 ? 1 : 0;
        x->bal = y->bal == 1 ? -1 : 0;
        y->bal = 0;
      } else {                          /* right-right */
        tRotL(t, p);
        p->bal = n->bal = 0;
      }
    }
    break;
  }
}

/* a node out: one with two children has its in-order successor, which
 * has no left child, relinked into its place -- the node lies in its
 * entry, so there is no item to swap -- and the rebalance starts where
 * the successor was taken from */
static void
tDel(
  struct tree *t
 ,struct tnod *n
){
  struct tnod *p;
  struct tnod *r;
  struct tnod *s;
  int fromLeft;

  fromLeft = 0;
  if (n->left && n->right) {
    for (s = n->right; s->left; s = s->left)
      ;
    if (s->parent == n) {
      p = s;                            /* n's right subtree loses its root */
      fromLeft = 0;
    } else {
      p = s->parent;
      fromLeft = 1;
      p->left = s->right;
      if (s->right)
        s->right->parent = p;
      s->right = n->right;
      n->right->parent = s;
    }
    s->left = n->left;
    n->left->parent = s;
    s->parent = n->parent;
    if (!n->parent)
      t->root = s;
    else if (n->parent->left == n)
      n->parent->left = s;
    else
      n->parent->right = s;
    s->bal = n->bal;
  } else {
    r = n->left ? n->left : n->right;
    p = n->parent;
    if (r)
      r->parent = p;
    if (!p)
      t->root = r;
    else if ((fromLeft = p->left == n))
      p->left = r;
    else
      p->right = r;
  }
  /* rebalance from p toward the root */
  while (p) {
    if (fromLeft)
      --p->bal;
    else
      ++p->bal;
    if (p->bal == 1 || p->bal == -1)
      break;                            /* the height is unchanged */
    if (!p->bal) {
      n = p;                            /* shorter: on up */
      if ((p = p->parent))
        fromLeft = p->left == n;
      continue;
    }
    if (!fromLeft) {                    /* the right shortened: the left two taller */
      n = p->left;
      if (n->bal == -1) {               /* left-right */
        struct tnod *y;

        y = n->right;
        tRotL(t, n);
        tRotR(t, p);
        p->bal = y->bal == 1 ? -1 : 0;
        n->bal = y->bal == -1 ? 1 : 0;
        n = y;
        n->bal = 0;
      } else {                          /* left-left */
        tRotR(t, p);
        if (!n->bal) {
          p->bal = 1;
          n->bal = -1;
          break;                        /* the height is unchanged */
        }
        p->bal = n->bal = 0;
      }
    } else {
      n = p->right;
      if (n->bal == 1) {                /* right-left */
        struct tnod *y;

        y = n->left;
        tRotR(t, n);
        tRotL(t, p);
        p->bal = y->bal == -1 ? 1 : 0;
        n->bal = y->bal == 1 ? -1 : 0;
        n = y;
        n->bal = 0;
      } else {                          /* right-right */
        tRotL(t, p);
        if (!n->bal) {
          p->bal = -1;
          n->bal = 1;
          break;
        }
        p->bal = n->bal = 0;
      }
    }
    if ((p = n->parent))
      fromLeft = p->left == n;
  }
}

/* the least node at or after the key, or 0 */
static struct tnod *
tLow(
  const struct tree *t
 ,const struct tnod *key
){
  struct tnod *n;
  struct tnod *m;

  for (m = 0, n = t->root; n;)
    if (tCmp(t, key, n) <= 0) {
      m = n;
      n = n->left;
    } else
      n = n->right;
  return (m);
}

/* the node after n in key order, or 0 */
static struct tnod *
tNext(
  struct tnod *n
){
  struct tnod *p;

  if (n->right) {
    for (n = n->right; n->left; n = n->left)
      ;
    return (n);
  }
  for (p = n->parent; p && n == p->right; p = p->parent)
    n = p;
  return (p);
}

/* XOR buf in place with HKDF(k, nonce || 'K' || seg), one call per
 * chunk */
static void
keystream(
  const struct acPar *S
 ,const unsigned char *k
 ,const unsigned char *nonce
 ,unsigned char *buf
 ,unsigned int len
){
  unsigned char info[AC_HASH_MAX + 1 + 4];
  unsigned char ks[KDF_MAX];
  unsigned int seg;
  unsigned int off;
  unsigned int chunk;
  unsigned int j;

  memcpy(info, nonce, CommitSz);
  info[CommitSz] = DOM_KEY;
  for (seg = 0, off = 0; off < len; ++seg, off += chunk) {
    chunk = len - off;
    if (chunk > KdfMax)
      chunk = KdfMax;
    info[CommitSz + 1] = seg >> 24;
    info[CommitSz + 2] = seg >> 16;
    info[CommitSz + 3] = seg >> 8;
    info[CommitSz + 4] = seg;
    Kdf->hkdf(k, KEY_LEN, info, CommitSz + 1 + 4, ks, chunk);
    for (j = 0; j < chunk; ++j)
      buf[off + j] ^= ks[j];
  }
  wipe(ks, len < KdfMax ? len : KdfMax);  /* as far as any chunk wrote */
}

/* the SSS code points from the hidden seed, cryptoMule's cmGeometry
 * (cm.h): pts[0] the secret point, pts[1..n-1] the R output points */
static void
geometry(
  const struct acPar *S
 ,const unsigned char *seed
 ,unsigned int n
 ,unsigned char *pts
){
  unsigned char info[2];
  unsigned char st[KDF_MAX];
  unsigned int got;
  unsigned int seg;

  memset(pts, 0, n);
  info[0] = DOM_GEO;
  for (got = 0, seg = 0; got < n; ++seg) {
    unsigned int i;

    info[1] = seg;
    Kdf->hkdf(seed, SEED_LEN, info, sizeof (info), st, KdfMax);
    for (i = 0; i < KdfMax && got < n; ++i) {
      unsigned int e;

      for (e = 0; e < got && pts[e] != st[i]; ++e)
        ;
      if (e == got)
        pts[got++] = st[i];
    }
  }
  wipe(st, KdfMax);                     /* as far as each segment wrote */
}

/* XOR buf in place with HKDF(ikm, apex || dom || idx): the pairwise
 * mask */
static void
mask(
  const struct acPar *S
 ,const unsigned char *ikm
 ,const unsigned char *apex
 ,unsigned char dom
 ,unsigned char idx
 ,unsigned char *buf
 ,unsigned int len
){
  unsigned char info[AC_HASH_MAX + 1 + 1];
  unsigned char m[MVAL_LEN];
  unsigned int j;

  memcpy(info, apex, CommitSz);
  info[CommitSz] = dom;
  info[CommitSz + 1] = idx;
  Kdf->hkdf(ikm, PSK_MASK_SIZE, info, CommitSz + 1 + 1, m, len);
  for (j = 0; j < len; ++j)
    buf[j] ^= m[j];
  wipe(m, sizeof (m));
}

/*
 * A T-subset of h parts in whack-a-mole order [cryptoMule assemble.c]:
 * a bad part among the first T is whacked out within 1 + T x (h - T)
 * tries wherever it sits.  Two instances run nested (shares outside,
 * shards inside), which is why the state is a struct and not the
 * enclosing frame.  sel receives the subset; 0 once every subset has
 * been produced.
 */
struct comb {
  unsigned int *sel;                  /* T: the subset, indices into 0..h-1 */
  unsigned int *a;                    /* d: positions among the first T swapped out, ascending */
  unsigned int *b;                    /* d: positions among the rest swapped in, ascending */
  unsigned int h;
  unsigned int t;
  unsigned int d;                     /* the current swap distance */
  int begun;
};

static int
combNext(
  struct comb *c
){
  unsigned int i;
  unsigned int j;

  if (!c->begun) {
    c->begun = 1;
    c->d = 0;
    goto fill;
  }
  for (i = c->d; i-- > 0;)            /* next d-subset of the rest */
    if (c->b[i] < c->h - c->d + i) {
      ++c->b[i];
      for (j = i + 1; j < c->d; ++j)
        c->b[j] = c->b[j - 1] + 1;
      goto fill;
    }
  for (i = c->d; i-- > 0;)            /* next d-subset of the first T, the rest from its start */
    if (c->a[i] < c->t - c->d + i) {
      ++c->a[i];
      for (j = i + 1; j < c->d; ++j)
        c->a[j] = c->a[j - 1] + 1;
      for (j = 0; j < c->d; ++j)
        c->b[j] = c->t + j;
      goto fill;
    }
  if (++c->d > c->t || c->d > c->h - c->t)
    return (0);
  for (j = 0; j < c->d; ++j) {
    c->a[j] = j;
    c->b[j] = c->t + j;
  }
fill:
  for (i = 0; i < c->t; ++i)
    c->sel[i] = i;
  for (i = 0; i < c->d; ++i)
    c->sel[c->a[i]] = c->b[i];
  return (1);
}

/*------------------------------------------------------------------------*/
/*  The seat's state.                                                     */
/*------------------------------------------------------------------------*/

/* a hand-back: this seat's own INITIAL, ECHO or READY to itself */
struct msg {
  unsigned int  inst;                 /* the position, this seat's own number */
  unsigned char byte;                 /* the tag byte: class, kind, value, a READY's bits */
  unsigned char process;
  unsigned char round;
  unsigned char initiator;
  unsigned char v[AC_HASH_MAX];       /* at round 0: the hash */
};

/* this seat's own distribution, as distribute leaves it */
struct own {
  unsigned char *sig;                 /* SigLen */
  unsigned char *shards;              /* R * shardLen: data, then parity */
  unsigned char *sig0;                /* -f 7: the apex signed again, at slot 0, for
                                       * a rotation's shape */
  unsigned char *sig1;                /* -f 8: the apex signed again, under the
                                       * successor; -f 10: at the next slot; -f 15:
                                       * at slot 0, for the payload's shape */
  struct own    *alt;                 /* -f 13: a second value for the position,
                                       * at the next slot (-f 13:o: the same) */
  unsigned char *apex1;               /* -f 14: the value sig1 signs, under the
                                       * successor's key */
  unsigned int   shardLen;            /* 0: a rotation or a noop */
  unsigned int   off;                 /* the slot it was signed at */
  unsigned int   ref;                 /* the instances presenting it, and the seat
                                       * while it is not agreed */
  int            underNext;           /* signed by the context this seat switched
                                       * to, not yet promoted to at the others */
  unsigned char  kind;                /* 0 a payload, AC_ROTATION, AC_NOOP */
  unsigned char  end;                 /* a rotation or noop carrying the end */
  unsigned char  altDealt;            /* -f 13: alt's sign part sent to seat t */
  unsigned char  apex[AC_HASH_MAX];   /* the value: signed, agreed */
  unsigned char  succ[AC_HASH_MAX];   /* a rotation's successor key: the value's
                                       * preimage after the key and slot */
  unsigned char  origHash[AC_HASH_MAX];
  unsigned char  sssRoot[AC_HASH_MAX];
  unsigned char  rsecRoot[AC_HASH_MAX];
  unsigned char  tab[1];              /* the R leaves, clear [seed][share_i], then
                                       * their sss proofs, then their rsec proofs,
                                       * sized by the run (OWN_*) */
};
#define OWN_SZ          (sizeof (struct own) + (N - 1) * (MVAL_LEN + 2 * PfSz))
#define OWN_LEAF(o, i)  ((o)->tab + (i) * MVAL_LEN)
#define OWN_SSSPF(o, i) ((o)->tab + (N - 1) * MVAL_LEN + (i) * PfSz)
#define OWN_RSECPF(o, i) ((o)->tab + (N - 1) * (MVAL_LEN + PfSz) + (i) * PfSz)

/* a row received at a previous step [Bracha87 Section 3]: one under a
 * name neither live nor recorded here, held to count when this seat
 * mints the name; the name is in its tag.  It lies in two trees: by its
 * name and its arrival, for the launch that mints the name, and by its
 * shape and its name, for one sender's rows of a shape under other
 * names; and a description in a third, by its name and its sender, for
 * the seats that describe one name alike; a seat behind holds tens of thousands, and a walk over all of
 * them at every arrival is what a slow host cannot pay */
struct ahead {
  struct tnod    byName;              /* the name, then the arrival */
  struct tnod    byShape;             /* the shape -- the tag byte's naming bits, a BESIDE's part
                                       * among them, and its four bytes -- then the name */
  struct tnod    byDesc;              /* a description's, its own 0 in any other: the name, then
                                       * the sender and the member of its leg, a byte each */
  unsigned char *b;
  unsigned int   len;
  unsigned char  part;                /* a unit part: the reconciliation's */
};
/* the tag of a held row, and its name */
#define AHEAD_TAG(a)    ((a)->b + 1 + (a)->b[0])
#define AHEAD_NAME(a) (AHEAD_TAG(a) + AC_TAG_NAME)
/* the distinct seats whose descriptions are held under the name in key
 * k, counted in c to T and no further: a lookup a seat, whatever else is
 * held under the name */
#define DESC_SEATS(V, c, n, k) \
  for ((c) = 0, (k).seq = 0; \
       (c) < Threshold && ((n) = tLow(&(V)->ahDesc, &(k))) && (n)->k0 == (k).k0 \
        && !memcmp((n)->key, (k).key, CommitSz - 1); \
       ++(c)) \
    (k).seq = (((n)->seq >> 8) + 1) << 8
/* a record by its name: where it lies in the retention, and the
 * position's assembly where a member left the live window under
 * threshold, or its machines rebuilt from the record for recover legs */
struct recIx {
  struct tnod    byName;
  struct inst   *kept;
  unsigned long  off;                 /* the newest copy */
  unsigned long  anchor;              /* the first: the position's place in the ring's order */
  unsigned char  done[1];             /* BITS(N): the seats owed nothing here, by their own
                                       * word (recHeard) or, where the record holds nothing
                                       * to carry to one, by that; then BITS(N): those whose
                                       * recover legs here were answered; then BITS(N): those
                                       * this record holds nothing to carry to, its
                                       * description alone owed them (DESC_OWED) */
};

/* a standalone Fig 1 instance and what this seat fed it, live until the
 * position leaves the live window, a recover leg until its record's
 * machines are let go */
struct gate {
  struct bracha87Fig1 *f;
  unsigned long swept;                /* when it was made, on the call's clock, or last
                                       * swept, on its pass's: its sweep is due its
                                       * cadence after, a leg tick for an exchange leg,
                                       * a tick for a recover leg or a value broadcast
                                       * alone */
  unsigned long said;                 /* when its last sweep ran, or it was made */
  unsigned long made;                 /* an exchange leg: when it was made (legCycMost) */
#ifdef AC_TEST
  unsigned long tSweptUs;             /* its last sweep, the test's own */
#endif
  unsigned char fed;                  /* FED_NONE, FED_INITIAL or FED_BOTH */
#ifdef AC_TEST
  unsigned char tSweeps;              /* it has had one */
#endif
  unsigned char owed;                 /* OWED(kind): taken, not yet said */
  unsigned char cycled;               /* an exchange leg: its cycle counted, 1, its end, 2 */
  unsigned char v[AC_HASH_MAX];       /* the v fed from the INITIAL */
};

/* X's distribute instance here, and X's unit to this seat as held: the
 * sign part first, verified alone, the shard under its root; held is
 * what the kind needs */
struct dist {
  unsigned char *sig;                 /* SigLen; the exchange unit carries it on */
  unsigned char *shard;               /* shardLen */
  unsigned char *stash;               /* a shard landed ahead of its sign part, unjudged */
  unsigned int   shardLen;
  unsigned int   stashLen;
  unsigned int   off;                 /* the signing offset the signature was made at */
  unsigned char  apex[AC_HASH_MAX];   /* the value, recomputed from what the part carries */
  unsigned char  succ[AC_HASH_MAX];   /* a rotation's successor key: the value's
                                       * preimage after the key and slot */
  unsigned char  origHash[AC_HASH_MAX];
  unsigned char  sssRoot[AC_HASH_MAX];
  unsigned char  rsecRoot[AC_HASH_MAX];
  unsigned char  unit[MVAL_LEN];      /* clear [seed][share_self] */
  unsigned char  sssProof[PROOF_MAX];
  unsigned char  rsecProof[PROOF_MAX];
  unsigned char  scp;
  unsigned char  ocp;
  unsigned char  underNext;           /* signed under X's successor: X has switched */
  unsigned char  kind;                /* 0 a payload, AC_ROTATION, AC_NOOP */
  unsigned char  end;                 /* a rotation or noop carrying the end */
  unsigned char  sign;                /* the sign part held */
  unsigned char  held;                /* and the shard under its root, for a payload */
  unsigned char  fedBeside;           /* the unit fed beside X's (initial, v) */
  unsigned char  accepted;            /* X's value accepted: Q(X) = 1 here */
};

/*
 * S's exchange unit of X, by S's leaf in X's distribution.  Its signed
 * header rides with it: an exchange unit can land before this seat has
 * accepted X's, and the apex it verified under is what assembly matches
 * against, so each held unit carries its own, laid out ahead of the
 * shard: [apex][what hashes to it][shard] -- a payload's orig_hash,
 * sssmk_root and rsecmk_root, the header from the sign part, or a
 * rotation's successor key, or nothing for a noop, EX_HDR bytes every
 * way, the longer of three commit widths and a key -- the shard grown on
 * when the data part verifies.
 */
struct exch {
  unsigned char *buf;                 /* CommitSz + EX_HDR + shardLen, held */
  unsigned char *stash;               /* a shard landed ahead of its sign part, unjudged */
  unsigned int   shardLen;
  unsigned int   stashLen;
  unsigned int   off;
  unsigned char  unit[MVAL_LEN];      /* clear [seed][share_S] */
  unsigned char  rsecProof[PROOF_MAX];/* from the sign part, for the shard's gate */
  unsigned char  scp;
  unsigned char  ocp;
  unsigned char  underNext;           /* signed under X's successor: X has switched */
  unsigned char  kind;                /* 0 a payload, AC_ROTATION, AC_NOOP */
  unsigned char  end;                 /* a rotation or noop carrying the end */
  unsigned char  sign;                /* the sign part held */
  unsigned char  held;                /* and the shard under its root, for a payload */
};
#define EX_APEX(e)  ((e)->buf)
/* VALMATCH for an exchange unit, whose apex is in its buffer */
#define VALMATCHX(v, e) (!memcmp((v), EX_APEX(e), CommitSz))
#define EX_HDR      (3 * CommitSz > SignSz ? 3 * CommitSz : SignSz)
#define EX_ORIG(e)  ((e)->buf + CommitSz)
#define EX_SUCC(e)  ((e)->buf + CommitSz)  /* a rotation's successor key,
                                            * where a payload's header starts */
#define EX_SSS(e)   ((e)->buf + 2 * CommitSz)
#define EX_RSEC(e)  ((e)->buf + 3 * CommitSz)
#define EX_SHARD(e) ((e)->buf + CommitSz + EX_HDR)

/*
 * The search over X's parts in hand, carried across arrivals: the pool
 * in arrival order, the K candidates found and the shard pool each was
 * searched against, so an arrival tries only the subsets that touch it.
 * The arrays are one block, carved, allocated when X first has a part
 * to search.
 */
struct search {
  unsigned char *triedK;              /* kcap x KEY_LEN: the K candidates, in the
                                       * order found; one block with the two below,
                                       * grown as found: every candidate cost a try,
                                       * so the try budget bounds them, never a list */
  unsigned char *kSel;                /* kcap x T: each candidate's share subset, pool indices */
  unsigned char *kSearched;           /* kcap: the shard pool size each
                                       * candidate was searched against */
  unsigned char *shareLeaf;           /* R: the share pool, leaves in
                                       * arrival order; one block with */
  unsigned char *shardLeaf;           /* R: the shard pool */
  unsigned int   cs;                  /* shares in the pool */
  unsigned int   cd;                  /* shards */
  unsigned int   csOld;               /* the share pool the last search saw */
  unsigned int   nK;
  unsigned int   nKold;               /* the candidates before the pass at T + 1
                                       * shares: it keeps its own only by a PASS */
  unsigned int   kcap;
  unsigned int   tries;
  unsigned int   partAt;              /* the leg tick the pool last grew */
  unsigned char  relaxed;             /* the pass without agreement: at T + 1 shares
                                       * over the new subsets, its candidates kept
                                       * only by a PASS; at the end over every subset */
  unsigned char  owed;                /* a search this seat's memory refused: tried again */
  unsigned char  final;               /* the position leaving the live window, or a kept member
                                       * an abandon past its last new part at threshold: the last
                                       * pass over what is held */
  unsigned char  kept;                /* under threshold at the position's end, or its
                                       * last pass owed: the record places its parts */
  unsigned char  reported;            /* X's second report is out */
  unsigned char  inconsistent;        /* the hash reproduced: a re-encode off a signed root */
  unsigned char  badShares[BITS(AC_SEATS)];       /* then held leaves off the re-encode */
  unsigned char  badShards[BITS(AC_SEATS)];
};

/*
 * One instance at one seat, a position of the live window: its ACS
 * seat, its n distribute instances and its legs, this seat's own
 * distribution in it, what it holds of the others', and what its
 * instances owe.  Its mask key per pair is walked from the seat's floor
 * at first use (keyWalk) and held here (kc) until the position is let
 * go.  Its tables lie over one block allocated at its launch, or a
 * record's machines' at the row naming the record, freed with it when
 * it is let go (instFree).
 */
struct inst {
  struct tnod      byName;            /* in the live window's tree, by prev */
  struct bkr94acs *a;                 /* the ACS seat, live until the
                                       * position leaves the live window */
  unsigned short  *oAcs;              /* [ba][q][k], k 0..Rounds: OWED, and the values */
  unsigned char   *saidG;             /* [ba][q][k], oAcs's block: the sweepGen a row of the
                                       * broadcast was last first said in, 0 once a sweep has
                                       * re-sent one */
  unsigned long   *rowUs;             /* [ba][q][k odd]: when a round's broadcast first owed here
                                       * what a sweep would re-send (rowCycMost); aQ's block */
  unsigned long   *rowCyc;            /* [k], the longest a broadcast of the round was owed so,
                                       * and [0] the position counted; the same block */
  unsigned char   *aQ;                /* BITS over [ba][q][k]: the instances a sweep step of
                                       * the ACS seat would re-send of, aQn of them */
  unsigned char   *rAcs;              /* [to], RACS_ROW each: a reply the library returned
                                       * on an arrival from to, owed it alone, a bit at
                                       * 2 (k N^2 + ba N + q) + kind - ECHO, the round
                                       * outermost, so the rounds in hand lead the row;
                                       * then
                                       * (RAVAL) [ba][q][k] the values replied, the
                                       * ECHO's in bits 0-1, the READY's in 2-3 */
  unsigned char   *blob;              /* this seat's message of this instance, MsgMax */
  unsigned int     blobLen;
  struct gate     *leg;               /* [X][S], N x N, f 0 until SUBSET; then the
                                       * recover legs, ROUT and RIN, N x N each */
  struct exch     *exch;              /* [X][leaf], N x (N - 1) */
  struct dist     *dist;              /* [X], N */
  struct search   *srch;              /* [X]: the search over X's parts in hand */
  unsigned char  **msg;               /* [X]: X's message, assembled, until the report */
  unsigned int    *msgLen;
  struct own      *own;               /* this seat's proposal */
  /* every table below lies over tab, the position's one block
   * (instCarve): pointers, structs, ints, bytes */
  unsigned char   *tab;
  /* the book as it stood at the launch: every signature of X in this
   * instance extracts to ROOT(X), or to ROOTNEXT(X) where one is
   * installed, and gen[X] counts X's contexts before it */
  unsigned int    *gen;
  unsigned int    *rDueG;             /* [to]: the replies owed it, of the legs */
  unsigned int    *rDueA;             /* and of the ACS instances */
  unsigned int    *rAtG;              /* [to]: no bit of the seat's rLeg row before this one is
                                       * set, where rDueG counts any: a reply owed lowers it,
                                       * one said raises it, so no pick reads the row from its
                                       * start */
  unsigned int    *rAtA;              /* and of its rAcs row, where rDueA does */
  unsigned long   *initUs;            /* [UNIT_AT]: when the hold of this seat's
                                       * (initial, v) to a seat, its unit beside it,
                                       * counts from: its last saying, then, where
                                       * that is later, its cadence's own send
                                       * before its last datagram left (egrLeftCb) */
  unsigned long   *saidUs;            /* [to]: this seat's value's last saying there */
  unsigned int    *unitIn;            /* [UNIT_AT]: its messages the framer holds */

  unsigned int    *descAt;            /* [to]: 1 + the tick a description alone was last owed
                                       * it, the position let go here and no record yet */
  unsigned char   *root;              /* X x SignSz */
  unsigned char   *rootNext;
  /* X's value as this seat holds it, accepted here by the ACS seat:
   * what the fold, assembly and the reports read */
  unsigned char   *val;               /* X x CommitSz */
  unsigned char   *dHash;             /* S x CommitSz: the hash of the
                                       * description S's recover legs carried */
  unsigned char   *kc;                /* j x PSK_MASK_SIZE: the position's mask key with j,
                                       * walked once (keyWalk) and wiped with the position */
  unsigned char   *hasNext;
  unsigned char   *hasVal;
  unsigned char   *verdict;
  unsigned char   *promoted;          /* X was promoted at this fold */
  unsigned char   *isRot;             /* X was assembled as a rotation */
  unsigned char   *isNoop;            /* X was assembled as a noop */
  unsigned char   *asmDue;            /* a part of X landed, or SUBSET,
                                       * or the position's end: try */
  unsigned char   *entered;           /* this seat entered X's agreement on X's value */
  unsigned char   *round;             /* the round X's agreement decided at here */
  unsigned char   *dHeld;             /* S's recover legs' description held, its hash in dHash */
  unsigned char   *kcOk;              /* j's key is in kc */
  unsigned char   *descDue;           /* [to]: that description not yet said */
  unsigned char   *acc;               /* 1: j's value accepted here; 2:
                                       * its agreement entered 0 here */
  unsigned char   *subset;            /* BITS(N) */
  unsigned char   *rLeg;              /* [to], RLEG_ROW each: a reply owed it of a leg,
                                       * a bit at 2 ix + kind - ECHO, ix among the 3N^2 */
  unsigned char   *rCopy;             /* copyBudget's, made on the first */
  unsigned int     rcvMem;            /* a recover leg its memory refused: no one's word covers it */
  unsigned int    *rCopyAt;           /* [to] the tick its row was cleared, then [N + to]
                                       * the leg tick its exchange legs' bits were */
  unsigned long    puts;              /* messages of this instance Put */
  unsigned long    gets;              /* rows and units of it taken */
  unsigned long    nmtUs;             /* when its (n - t)th agreement decided 1 here */
  unsigned long    launchUs;          /* when it launched here */
  unsigned long    sweptUs;           /* its agreement's last sweep, when it began;
                                       * before one, its launch */
  unsigned long    aQUs;              /* its launch to the last input after which its ACS
                                       * seat owed no re-send, counted (agreeCycMost) */
  unsigned int     num;               /* 1.. : this seat's launch count, the
                                       * position's number in reports and records */
  unsigned int     aOwed;             /* ACS instances owing */
  unsigned int     gOwed;             /* standalone instances owing */
  unsigned int     aScan;
  unsigned int     gScan;
  unsigned int     subsetCnt;
  unsigned int     launchTick;
  unsigned int     subsetTick;
  unsigned int     ones;              /* its agreements decided 1 here */
  unsigned int     nmtTick;           /* the tick the (n - t)th of them did */
  unsigned int     foldTick;
  unsigned int     legCnt;            /* standalone instances made, recover legs among them */
  unsigned int     legGone;           /* and at their abandon count */
  int              haveSubset;
  int              subsetDue;
  int              acsAbandoned;      /* its agreement let go, its subset had, or at the ceiling */
  int              look;              /* something landed or ended here since the work
                                       * last looked (LOOK) */
  unsigned int     aQn;
  int              aQd;               /* aQUs counted once */
  int              aQe;               /* its end counted (agreeEnds) */
  int              ceiling;           /* abandoned at the round ceiling */
  int              acsSubset;         /* its ACS seat returned SUBSET: here or after a DISCOVER */
  int              ownDue;            /* launched, its value broadcast waits
                                       * for the talk with no pass in hand */
  int              recovered;         /* the subset from T descriptions alike */
  int              stepped;           /* folded: the book moved, the link minted */
  int              last;              /* the chain's last link: more than t members carry the end */
  int              again;             /* this seat's proposal is presented again: a rotation,
                                       * or a payload the caller gave the same bytes of */
  int              ending;            /* leaving the live window: the last pass and the
                                       * reports first */
  struct recIx    *rx;                /* left the live window, its assembly kept: its record */
  int              gone;              /* and the retention let the record go, every member
                                       * reported: its machines go */
  int              loaded;            /* this seat's units of the members taken from the record */
  int              recDue;            /* a part of this seat's distribution placed past
                                       * the position's end, its member reported or not:
                                       * the record's copy due */
  unsigned int     endTick;           /* the tick it left the live window */
  unsigned int     lateAt;            /* under a record: the tick the last new part of a
                                       * unit of its dealer's came, 0 none; the rest comes
                                       * on its value broadcast's and its recover leg's
                                       * re-sends, both at the tick */
  unsigned int     lagUntil;          /* -z: the tick its INITIAL is held to */
  unsigned int     rot;               /* members that are rotations */
  unsigned int     noop;              /* members that are noops */
  unsigned int     promo;             /* members signed under their successor */
  int              switched;          /* this seat switched at this launch */
  int              asked;             /* the caller asked at this launch: once, its message
                                       * kept while the launch waits on this seat's memory */
  unsigned char    link[AC_HASH_MAX];       /* the link it minted: the next position's name */
#ifdef AC_TEST
  unsigned long    tSweptUs;          /* its last sweep, the test's own */
  unsigned char    tSweeps;           /* it has had one */
#endif
  unsigned char    sweepGen;          /* 1..255: its agreement's sweeps, counted round */
  unsigned char    launched;                /* this seat's value broadcast made (step 0) */
  unsigned char    reported0;               /* the chain's report of this instance is out */
  unsigned char    prev[AC_HASH_MAX];       /* the chain hash at its launch: its name */
};
/* what is left of w microseconds from at, on the clock now */
#define LEFT(at, w, us) ((us) - (at) >= (w) ? 0 : (w) - ((us) - (at)))
/* the sweeps of an agreement, a base tick apart, from an (initial, v)
 * with a unit beside it, said to a seat, to the one that says it there
 * again: the first a tick past the send, the unit's feedback, at most
 * ceil(tick / base) + 1 sweeps on.  Step 2's patience is that many for
 * each of its own.  One that left later than the tick's own send goes
 * again as much later, and patience counts the others' sweeps: a seat
 * whose value comes past them is later than the declared latency */
#define INIT_SWEEPS ((TickMs - 1) / BaseTickMs + 2)
/* the row in hand's mark in saidG */
#define SAIDG_AT(V) (((V)->eX * N + (V)->eS) * (Rounds + 1) + (V)->eK)
/* how long past its last sweep a live position's agreement is swept: a
 * tick past its launch, the first, since what it says then is answered
 * only once the seats have taken the units every value broadcast sends
 * beside its INITIAL, the tick's work; a base tick after, while it runs;
 * a tick once its subset is held, when nothing here waits on it and what
 * it owes another seat goes in the replies that seat's rows draw too */
#define SWEEP_US(I) ((unsigned long)((I)->haveSubset || (I)->sweptUs == (I)->launchUs ? TickMs : BaseTickMs) * 1000)
/* due in the pass in hand: on the pass's clock, and one launched since
 * the pass began is past that clock, so not due until another begins */
#define SWEEPDUE(V, I) (!(I)->acsAbandoned && (V)->passUs - (I)->sweptUs <= ~0UL / 2 \
                        && (V)->passUs - (I)->sweptUs >= SWEEP_US(I))
/* a position's sweeps have run an abandon of ticks past the tick it
 * launched in */
#define PAST_ABANDON(V, I) ((V)->ticks - (I)->launchTick > Abandon)
/*
 * A row moves one link, and many are live, so no row or datagram walks them
 * all to find what is due.  What makes work marks its link (LOOK), and the
 * work looks at the links marked, oldest first.  What a link owes is kept
 * as the first link that may owe it, by number: an owing lowers it (OWES, to
 * every seat's; REPLIES, to one's), and the look that finds nothing before a
 * link raises it, so it may stand early, which costs a look, and never late.
 * The live window's numbers run without a gap, its newest launched, so a
 * number is a place in it (LIVE_AT, the first at or past a number), and two
 * are compared as places, since the number may wrap.  A kept assembly is out
 * of their run: a mark of its own says one may owe.  The test build walks
 * every link all the same and holds what the marks say to it.
 */
#define LOOK(V, I)       ((I)->look = (V)->look = 1)
#define LIVE_NUM(V, at)  ((V)->launched - (V)->nLive + 1 + (at))
#define LIVE_AT(V, num)  ((num) - LIVE_NUM(V, 0) <= (V)->nLive ? (num) - LIVE_NUM(V, 0) : 0)
#define OWES(V, I)       ((V)->owedKept |= (I)->rx != 0 \
                          ,(V)->owedAt = (I)->num - LIVE_NUM(V, 0) < LIVE_AT(V, (V)->owedAt) ? (I)->num : (V)->owedAt)
#define REPLIES(V, I, j) ((V)->replyKept[j] |= (I)->rx != 0 \
                          ,(V)->replyAt[j] = (I)->num - LIVE_NUM(V, 0) < LIVE_AT(V, (V)->replyAt[j]) ? (I)->num : (V)->replyAt[j])
/* a seat's row of reply bits: over the ACS instances, over the legs */
#define RACS_ROW    BITS(2 * N * N * (Rounds + 1))
#define RLEG_ROW    BITS(6 * N * N)
/* a reply bit of an exchange leg's: among the N x N, off the diagonal */
#define COPY_LEG(b) ((b) < 2 * N * N && (b) / 2 / N != (b) / 2 % N)
/* and one of an agreement's, its value broadcasts' among them */
#define COPY_ACS(b) ((b) >= 8 * RLEG_ROW)
#define RAVAL(in)   ((in)->rAcs + N * RACS_ROW)
/* the block the tables by X lay over: N pointers, 2N^2 + N longs and this
 * seat's turns, 7N + 2N^2 ints, 4N hashes, N mask keys, 13N bytes, the
 * subset's bitmap and the legs' reply bits */
#define INST_TAB_SZ (N * (sizeof (unsigned char *) + sizeof (unsigned long)) \
                     + 2UL * N * N * (sizeof (unsigned long) + sizeof (unsigned int)) + N * sizeof (struct dist) \
                     + 3 * N * N * sizeof (struct gate) + N * (N - 1) * sizeof (struct exch) \
                     + N * sizeof (struct search) + 7 * N * sizeof (unsigned int) \
                     + 2 * N * (SignSz + CommitSz) + N * PSK_MASK_SIZE + 13 * N + BITS(N) + N * RLEG_ROW)
#define ROOT(in, x)     ((in)->root + (x) * SignSz)
#define ROOTNEXT(in, x) ((in)->rootNext + (x) * SignSz)
#define VAL(in, x)      ((in)->val + (x) * CommitSz)

/* one holder of a proposal lets go; the last frees it */
static void
ownDrop(
  const struct acPar *S
 ,struct own *o
){
  if (!o || --o->ref)
    return;
  wipe(o->tab, (N - 1) * MVAL_LEN);  /* the leaves: the shares */
  free(o->sig);
  free(o->sig0);
  free(o->sig1);
  free(o->apex1);
  free(o->shards);
  ownDrop(S, o->alt);
  free(o);
}

/* a position's tables laid over its one block, by alignment: the
 * pointer arrays, the structs (each holds a pointer, so its size is a
 * multiple of one), the ints, the bytes */
static void
instCarve(
  const struct acPar *S
 ,struct inst *in
 ,unsigned char *tab
){
  in->tab = tab;
  in->msg = (unsigned char **)tab;
  in->initUs = (unsigned long *)(in->msg + N);
  in->saidUs = in->initUs + 2 * N * N;
  in->dist = (struct dist *)(in->saidUs + N);
  in->leg = (struct gate *)(in->dist + N);
  in->exch = (struct exch *)(in->leg + 3 * N * N);
  in->srch = (struct search *)(in->exch + N * (N - 1));
  in->msgLen = (unsigned int *)(in->srch + N);
  in->gen = in->msgLen + N;
  in->rDueG = in->gen + N;
  in->rDueA = in->rDueG + N;
  in->descAt = in->rDueA + N;
  in->unitIn = in->descAt + N;
  in->rAtG = in->unitIn + 2 * N * N;
  in->rAtA = in->rAtG + N;
  in->root = (unsigned char *)(in->rAtA + N);
  in->rootNext = in->root + N * SignSz;
  in->val = in->rootNext + N * SignSz;
  in->dHash = in->val + N * CommitSz;
  in->kc = in->dHash + N * CommitSz;
  in->hasNext = in->kc + N * PSK_MASK_SIZE;
  in->hasVal = in->hasNext + N;
  in->verdict = in->hasVal + N;
  in->promoted = in->verdict + N;
  in->isRot = in->promoted + N;
  in->isNoop = in->isRot + N;
  in->asmDue = in->isNoop + N;
  in->entered = in->asmDue + N;
  in->round = in->entered + N;
  in->dHeld = in->round + N;
  in->kcOk = in->dHeld + N;
  in->acc = in->kcOk + N;
  in->descDue = in->acc + N;
  in->subset = in->descDue + N;
  in->rLeg = in->subset + BITS(N);
}

/*
 * A position let go: what it allocated is freed, the secrets among it
 * wiped -- the units, the K candidates, a message not yet reported, and
 * the mask keys in its tables.
 */
static void
instFree(
  const struct acPar *S
 ,struct inst *in
){
  unsigned int i;
  unsigned int j;

  if (!in)
    return;
  ownDrop(S, in->own);
  for (i = 0; i < N; ++i) {
    free(in->dist[i].sig);
    free(in->dist[i].shard);
    free(in->dist[i].stash);
    for (j = 0; j < N - 1; ++j) {
      free(EXCH(in, i, j).buf);
      free(EXCH(in, i, j).stash);
    }
    for (j = 0; j < N; ++j) {
      free(LEG(in, i, j).f);
      free(ROUT(in, i, j).f);
      free(RIN(in, i, j).f);
    }
    if (in->srch[i].triedK)             /* the K candidates */
      wipe(in->srch[i].triedK, in->srch[i].kcap * KEY_LEN);
    free(in->srch[i].triedK);
    free(in->srch[i].shareLeaf);
    if (in->msg[i]) {                   /* a message not yet reported */
      wipe(in->msg[i], in->msgLen[i]);
      free(in->msg[i]);
    }
  }
  wipe(in->tab, INST_TAB_SZ);           /* the units and their code points, the mask keys */
  free(in->tab);
  free(in->a);
  free(in->oAcs);
  free(in->rowUs);
  free(in->rAcs);
  free(in->rCopy);
  free(in->rCopyAt);
  if (in->blob)                         /* the caller's, written as far as it chose */
    wipe(in->blob, MsgMax);
  free(in->blob);
  free(in);
}

#ifdef AC_TEST
#define TESTFAULT(V) ((V)->test ? (V)->test->fault : 0)
/* -f 16: the second rotation, made at this instance and never presented
 * again */
#define TESTBOOK(V, I) (TESTFAULT(V) == AC_FAULT_BOOK && (V)->test->dealtAt == (I)->num)
/* -0: past that many said, a description alone waits until a record is
 * let go under one owed */
#define TESTDESCHELD(V) ((V)->test && (V)->test->descHeld && (V)->c.descAlone >= (V)->test->descHeld \
                         && !(V)->test->descGone)
/* the harness's memory refusing X's search at one allocation, until the
 * position's end keeps X, or ever */
#define TESTREFUSE(V, x, s, at) ((V)->test && (V)->test->refuse == (x) + 1 && (V)->test->refuseAt == (at) \
                                 && (!(s)->kept || (V)->test->refuseEver))
/* a call e at site k of memory path p whose failure f this seat takes as
 * its memory's -- an allocation, or a library's through the hash suite's
 * allocator -- failing at its first reach under memOnce, and at as many
 * reaches again as memAgain counts for it: the call is not made, and f is
 * what it returned */
#define TESTCALL(V, p, k, f, e) ((V)->test && (V)->test->memOnce \
                                 && (!((V)->test->memDone[p] & 1UL << (k)) ? ((V)->test->memDone[p] |= 1UL << (k)) != 0 \
                                     : (V)->test->memAgain && (V)->test->memAgainP == (p) && (V)->test->memAgainK == (k) \
                                       && (V)->test->memAgain--) ? (f) : (e))
#define TESTALLOC(V, p, k, e) TESTCALL(V, p, k, 0, e)
/* the kept table's first room: 8, or the harness's */
#define KEPT_FIRST(V) ((V)->test && (V)->test->keptFirst ? (V)->test->keptFirst : 8)
/* a rule the reading proves, checked at every test run; a running seat
 * never aborts */
#define TESTASSERT(e) assert(e)
#else
#define TESTFAULT(V) 0
#define TESTBOOK(V, I) 0
#define TESTDESCHELD(V) 0
#define TESTREFUSE(V, x, s, at) 0
#define TESTCALL(V, p, k, f, e) (e)
#define TESTALLOC(V, p, k, e) (e)
#define KEPT_FIRST(V) 8
#define TESTASSERT(e) ((void)0)
#endif

/* what seat() is entered on */
#define EV_GO    0
#define EV_INPUT 1
#define EV_WORK  2

struct ac {
  struct pskTab            *egrTab;   /* the framers' gate */
  struct pskTab            *igrTab;
  unsigned char            *obuf;     /* the held message, for the egress framer */
  unsigned char            *ubuf;     /* one part of a unit or a description, PartMax */
  unsigned char            *pbuf;     /* the proposal's huffman stream, the ciphertext
                                       * bound: a message past it is refused at the ask */
  void                     *hCtx;     /* the fold's link hash, the commit role's, and the
                                       * digest a key signs, the sign role's: a context
                                       * of the larger of the two, made once */
  struct inst              *launching; /* a launch this seat's memory held: no number, no
                                       * slot spent, taken again at the next call */
  struct msg               *q;        /* the hand-back queue, grows */
  unsigned long            *rttUs;    /* by seat: when this seat's value broadcast's INITIAL
                                       * was first said to it, at instance rttNum */
  unsigned int             *rttNum;
  unsigned char            *rttOpen;  /* its echo of that one not yet in */
  unsigned char            *replyKept; /* by seat: a kept assembly may owe it a reply (REPLIES);
                                       * rttOpen's block */
  unsigned int             *rowTick;  /* by seat, 1 + the tick its row was last taken
                                       * as word of a name past the rows held; then, by seat,
                                       * the newest position its proven rows have named
                                       * (NAMED): it has folded every one before that; then,
                                       * by seat, 1 + the tick a row of its last drew a
                                       * description alone (DESC_AT) */
  unsigned int             *replyAt;  /* by seat: no live link before this one owes it a reply
                                       * (REPLIES); rowTick's block */
  struct recIx            **descTo;   /* by seat: the record whose description alone it is owed */
  struct recIx             *recNew;   /* the newest record: the last position to leave here */
  unsigned long            *tickNow;  /* by seat, two each: the message bytes sent it and
                                       * completed from it this tick so far */
  unsigned int              qCap;
  unsigned int              putAt;    /* the held message's why, class and kind: saidBytes */
  unsigned int              qHead;
  unsigned int              qTail;
  unsigned int              fl;       /* the talk's stop: the seat whose replies it serves,
                                       * this seat's own its own word */
  unsigned int              flIdle;   /* the stops passed with nothing since the last turn */
  unsigned int              self;
  unsigned int              ticks;    /* this seat's tick count, the trace's stamp */
  unsigned int              baseTicks; /* base ticks begun here, at the first call past the last:
                                       * the window of a copy's one reply of an agreement */
  unsigned int              legTicks; /* and the exchange legs' count, a leg tick past the
                                       * last, read at a tick: what the windows that wait
                                       * on their sweeps count in; the go the first */
  struct inst             **live;     /* the links whose machines run here, oldest first */
  struct inst             **kept;     /* the assemblies records keep, members under
                                       * threshold at their position's end,
                                       * and a record's machines rebuilt for recover legs */
  unsigned int              nKept;
  unsigned int              keptCap;
  /*
   * The retention: the declared bytes holding the records of the
   * positions that left the live window, consecutive from the tail, the
   * oldest, to the head, where the next is written; the newest
   * overwrites the oldest, and the second window ends at the tail.  A
   * record is what this seat's machines for the position start again
   * from, on a row naming it, and run on until the tail passes it.
   */
  unsigned char            *rec;
  unsigned long             recHead;  /* where the next record goes */
  unsigned long             recTail;  /* the oldest record */
  unsigned int              recCount;
  unsigned int              nLive;
  unsigned int              liveCap;
  unsigned int              launched; /* instances launched here */
  unsigned int              folded;   /* instances folded here */
  unsigned int              nAhead;   /* rows held ahead */
  unsigned int              behindAt; /* the tick the seats behind the newest record were
                                       * last owed its description, 0 since it was written */
  struct tree               ahName;   /* the rows held ahead, by name and arrival */
  struct tree               ahShape;  /* and by shape and name */
  struct tree               ahDesc;   /* the descriptions among them, by name and sender */
  struct tree               recName;  /* the records, by name */
  struct tree               liveName; /* the live links, by name */
  unsigned long             ahSeq;    /* the arrivals held, numbered */
  mlsCtx_t                  mls;      /* the signing context; the private data is
                                       * owned, wiped at the switch and at exit */
  mlsCtx_t                  mlsNext;  /* its successor, once the rotation is made */
  struct own               *pend;     /* this seat's rotation, until it is agreed:
                                       * excluded, it is presented again */
  struct own               *cache;    /* this seat's payload a subset left out: presented
                                       * again where the caller gives the same bytes */
  unsigned int              slot;     /* the next payload slot of the signing context */
  unsigned int              gen;      /* contexts this seat has spent */
  unsigned int              kmacSz;   /* a pair's keyed HMAC, the kdf role's ktsize */
  int                       avail;    /* the caller has a message to propose, with no
                                       * position in hand: the next pass launches one */
  int                       rotated;  /* the signing context's rotation is made */
  unsigned char             cur[AC_HASH_MAX]; /* the signing context's key: every value
                                               * this seat signs is hashed under it first */
  /* the book: pub[X] is X's key, pubNext[X] the successor X's agreed
   * rotation installed, promoted[X] the contexts X has left */
  unsigned char            *pubNext;  /* X x SignSz (PUBNEXT) */
  unsigned char            *hasNext;
  unsigned int             *promoted;
  /*
   * Per seat, what gates its signatures.  The high water is the signing
   * offset, context and slot, of the newest value of X's a SUBSET took,
   * with that value and the last position whose SUBSET took X: it is
   * raised at a fold and nowhere else.  An arriving part is judged
   * against it and moves none of it: at it under the same value is a
   * re-send or a proposal presented again; at or past that position, at
   * it under another value is the one-time slot leaked and below it is
   * an old signature re-dealt, and each is refused.
   */
  unsigned int             *hwGen;
  unsigned int             *hwOff;
  unsigned int             *hwPos;
  unsigned char            *hwApex;   /* X x CommitSz (HWAPEX) */
  unsigned char            *hwSet;
  struct acCounters         c;
  struct acSeatCounters    *sc;       /* [X]: what this seat counts of X, by the in-tag
                                       * sender or the signer (SEATC) */
  struct rsecFrmEgr         egr;      /* the framers, this seat's alone */
  struct rsecFrmIgr         igr;
  unsigned char            *psk;      /* X x PSK_SIZE (PSKROW): each pair's gate slice,
                                       * until the go copies it to the framers and
                                       * wipes the row; the deal keys the HMAC slice
                                       * and copies the mask slice, so only the floor
                                       * (FLOORIKM) holds the dealt mask IKM */
  unsigned char            *kmac;     /* X x kmacSz (KMAC): each pair's message HMAC,
                                       * keyed at the deal */
  unsigned char            *pub;      /* X x SignSz (PUB): the dealt public keys */
  /*
   * The chain and the keys.  chain is the dealt genesis folded, at
   * every fold, with the subset and the members' hashes into the next
   * link, which is the next position's name.  One position's whole flow
   * masks under one key per pair, the DIST and EXCH domains keeping its
   * two keystreams apart, and that key is the dealt one stepped by
   * HKDF(key, link || 'R') over the link of every position before it.
   * Two keys are held per pair, as cryptoMule's keystate holds its
   * current step and its retention floor [cryptoMule README, Forward
   * secrecy]: curIkm, the oldest live position's, from which every live
   * position's is walked forward over the links the live window holds
   * (keyWalk), and floorIkm, the oldest record's, from which a record's
   * is walked over the links of the records before it when its machines
   * run; each walked at first use and held with its position (kc).
   * When a position leaves the live window the current step moves over
   * the link it minted, and when its record leaves the retention the
   * floor does and the position's held keys are wiped, and the masks
   * under the key before that step cannot be made here again: what a
   * seat holds per position is derivable from the floor, and goes with
   * it.
   */
  unsigned char             chain[AC_HASH_MAX];
  unsigned char            *curIkm;   /* X x PSK_MASK_SIZE (CURIKM) */
  unsigned char            *floorIkm; /* X x PSK_MASK_SIZE (FLOORIKM) */
  unsigned char            *tab;      /* the block the tables above lay over (make carves it) */
  struct acPar              p;        /* the run's parameters, S in every seat-side function */
  mlsHsh_t                  mlsPlug;  /* the sign suite as the signature plugs it */
  sssMkHsh_t                sssPlug;  /* the commit suite as the two Merkle */
  rsecMkHsh_t               rsecPlug; /* libraries plug it */
  const struct acCb        *cb;       /* the application: cbs, copied at acInit */
  struct acCb               cbs;
#ifdef AC_TEST
  struct acTest            *test;     /* the harness's hooks, or 0 */
#endif
  /*
   * The seat's frame across the caller's calls: the message held for
   * the egress framer, the send in hand, the sweep pass and its step,
   * what a launch left.
   */
  struct bkr94acsAct       *acts;
  struct bkr94acsAct       *sActs;    /* the pass's step, ACS */
  struct inst              *heldI;    /* the held message's instance */
  struct inst              *eI;       /* the send in hand's, and the pass's */
  struct gate              *eG;       /* the send in hand: its instance */
  struct gate              *sG;       /* the pass's step, standalone */
  unsigned char            *rtab;     /* the reports' tables by seat: one of
                                       * N x commitSz, one of N x signSz, N kinds, four bitmaps */
  unsigned long             lastTickUs;
  unsigned long             passUs;     /* when the pass in hand, or the last, began */
  unsigned long             baseTickUs;  /* the call that last stepped baseTicks */
  unsigned long             eAgeUs;      /* the send in hand to rj: since its hold there
                                          * counts from, a unit's; else its position's launch */
  unsigned long             legTickUs;  /* the tick that last stepped legTicks */
  unsigned long             recvNow;  /* message bytes completed from every seat this tick
                                       * so far */
  unsigned long             sweepAt;  /* the live agreement whose sweep is due first: its last, */
  unsigned long             sweepWait; /* and its cadence from there, 0 none */
  unsigned long             egrEndUs; /* when what the framer was given has all left, at its pace */
  unsigned long             legTalkUs; /* the leg tick's own send, as talkUs the tick's */
  unsigned long             talkUs;   /* how far the talk runs ahead of
                                       * the wire: the tick's own send */
  unsigned int              outMax;
  unsigned int              held;     /* the held message's length, in obuf */
  unsigned int              eCls;     /* the send in hand: class, */
  unsigned int              eX;       /* process, */
  unsigned int              eS;       /* initiator, */
  unsigned int              eR;       /* a recover leg's returner, 0 otherwise, */
  unsigned int              eK;       /* round, */
  unsigned int              eKind;    /* kind, */
  unsigned int              eVal;     /* BA value, */
  unsigned int              eJ;       /* the recipient reached, */
  unsigned int              eU;       /* and which part of its unit is next:
                                       * 0 none, 1 the sign, 2 the data,
                                       * 4 -f 13's second sign part,
                                       * 5 its data part (-f 13:w) */
  unsigned int              eTo;      /* a reply's one recipient */
  unsigned int              swPhase;  /* where the pass is */
  unsigned int              sN;       /* the step's actions */
  unsigned int              sA;
  unsigned int              sI;
  unsigned int              sIx;      /* the pass: which live instance */
  unsigned int              sCls;
  unsigned int              sX;
  unsigned int              sS;
  unsigned int              sR;
  int                       heldUnit; /* the message held is a unit */
  int                       eActive;
  int                       eRecip;   /* the send in hand goes to sRecip only */
  int                       eERecip;  /* or, an ECHO re-send, to sERecip only */
  int                       eSweep;   /* it is a re-send */
  int                       eOne;     /* it is a reply, to eTo alone */
  int                       flGo;     /* the stop took its turn: a message of it left */
  int                       eGate;    /* it is a standalone instance's: a leg, or this seat's
                                       * value broadcast alone */
  int                       eHeardOk; /* it goes to the seats not in eHeard */
  int                       sMore;
  int                       sRows;    /* the pass is the agreements' alone, between the ticks */
  int                       sNew;     /* the position in hand has had none of its sweep yet */
  int                       sRecipOk;
  int                       sERecipOk; /* the step's ECHO re-send, to sERecip only */
  int                       talkWork; /* a step's own actions left work, or the pass ended */
  unsigned int              owedAt;   /* no live link before this one owes a send (OWES) */
  unsigned int              aheadAt;  /* none before this one has a row held ahead, aheadDue */
  int                       owedKept; /* a kept assembly may owe one */
  int                       look;     /* a link is marked (LOOK) */
  int                       subsetDue; /* one may have its SUBSET's legs to launch */
  int                       letGo;    /* a tick, or a subset had: an agreement may be past its count */
  int                       ownDue;   /* a link's value broadcast may wait for the talk */
  int                       sweepOld; /* what sweepAt reads has moved since it was read */
  int                       aheadDue; /* a launch: rows held ahead may be its */
  int                       aheadMore; /* this call took one; the next takes the next */
  int                       aheadNew; /* a row under a name neither live nor recorded
                                       * here arrived since the last launch: a position
                                       * past this seat's head at its sender, or a name
                                       * it cannot place; or T seats' descriptions are
                                       * held under one, at a DISCOVER's fold and when
                                       * one is said again */
  int                       ended;    /* the caller's end: every value this
                                       * seat signs from here carries it */
  unsigned int              lastLink; /* the position the chain ended at here, 0 for none yet */
  unsigned int              lastGone; /* the leg tick that link left the live window, its record
                                       * the retention's: an abandon of leg ticks from it, rows
                                       * naming a record start recover legs, then nothing new
                                       * starts */
  int                       quiet;    /* the caller's stop: nothing more is
                                       * said, what the framer holds goes */
  int                       went;     /* acGo given: the seat runs, its first launch made or due */
  int                       launchDue; /* a launch begun and not yet made: its memory refused */
  unsigned char             par[PAR_SZ]; /* the parity table, derive's */
  unsigned char             sOut[BRACHA87_FIG1_OUT];
  unsigned char             sRecip[BITS(AC_SEATS)];
  unsigned char             sERecip[BITS(AC_SEATS)];
  unsigned char             eHeard[BITS(AC_SEATS)];
};
/* the reports' tables over rtab */
#define RT_HASH(V)  ((V)->rtab)
#define RT_SUCC(V)  ((V)->rtab + (V)->p.n * (V)->p.commitSz)
#define RT_KIND(V)  ((V)->rtab + (V)->p.n * ((V)->p.commitSz + (V)->p.signSz))
#define RT_BITS(V, k) (RT_KIND(V) + (V)->p.n + (k) * BITS((V)->p.n))
#define RT_END(V)   (RT_BITS(V, 4))
#define RT_SZ(V)    ((V)->p.n * ((V)->p.commitSz + (V)->p.signSz) + 2 * (V)->p.n + 4 * BITS((V)->p.n))
/* the block: 4N ints, then the bytes; the live window's pointers are
 * their own allocation, grown at a launch */
#define CTX_TAB_SZ (4 * N * sizeof (unsigned int) + N * (2 * SignSz + CommitSz + PSK_SIZE + 2 * PSK_MASK_SIZE + 2))
#define PUB(V, x)      ((V)->pub + (x) * SignSz)
#define PUBNEXT(V, x)  ((V)->pubNext + (x) * SignSz)
#define HWAPEX(V, x)   ((V)->hwApex + (x) * CommitSz)
#define PSKROW(V, x)   ((V)->psk + (x) * PSK_SIZE)
#define KMAC(V, x)     ((V)->kmac + (x) * (V)->kmacSz)
#define CURIKM(V, x)   ((V)->curIkm + (x) * PSK_MASK_SIZE)
#define FLOORIKM(V, x) ((V)->floorIkm + (x) * PSK_MASK_SIZE)
/* what this seat counts of seat x: never of itself, whose rows are
 * hand-backs */
#define SEATC(V, x)    ((V)->sc[(x)])

/* the coin: the caller's randomness, local to the seat, unpredictable
 * to the scheduler */
static unsigned char
coinFn(
  void *ctx
){
  const struct ac *V;
  unsigned char b;

  V = ctx;
  V->cb->random(V->cb->ctx, &b, 1);
  return (b & 1);
}

/*
 * The state trace: one line per transition of one seat, stamped with
 * its tick, to the application's trace callback, so a run reads as N
 * timelines.
 */
static void
trace(
  const struct ac *V
 ,unsigned int inst
 ,const char *fmt
 ,...
){
  char line[64 + 16 * AC_SEATS];       /* the formats are this file's;
                                        * the subset line is the longest */
  va_list ap;
  int n;

  if (!V->cb->trace)
    return;
  n = sprintf(line, "t=%u p=%u i=%u ", V->ticks, V->self, inst);
  va_start(ap, fmt);
  vsprintf(line + n, fmt, ap);
  va_end(ap);
  V->cb->trace(V->cb->ctx, line);
}

/*
 * The framers' gate: each framer's context holds the gate slice of the
 * seat's row of the mesh, one per other seat.  Egress keys on the
 * destination, found by its address; ingress keys on the in-tag sender
 * byte, the framer's tagOwner, and the framer refuses a fragment
 * claiming another -- the kernel's source address is never consulted.
 */
struct pskTab {
  const struct acPar *p;              /* the seat's parameters */
  unsigned int        self;
  unsigned char       psk[1];         /* N x PSK_HASH_SIZE */
};
#define PSKTAB_SZ (sizeof (struct pskTab) + N * PSK_HASH_SIZE)

/* the address is emit's, one byte: the destination seat, never this one,
 * whose self-messages go to its queue */
static void
gateSignCb(
  void *ctx
 ,const unsigned char *adr
 ,unsigned char *dst
 ,const unsigned char *src
 ,unsigned int len
){
  struct pskTab *tab;

  tab = ctx;
  TESTASSERT(adr[0] == 1 && adr[1] < tab->p->n && adr[1] != tab->self);
  halfsiphash(src, len, tab->psk + adr[1] * PSK_HASH_SIZE, dst);
}

static int
gateVrfyCb(
  void *ctx
 ,const unsigned char *adr
 ,const unsigned char *mac
 ,const unsigned char *src
 ,unsigned int len
){
  struct pskTab *tab;
  const struct acPar *S;
  unsigned char computed[GATE_SIZE];
  unsigned int sender;
  unsigned int i;
  unsigned char diff;

  (void)adr;
  tab = ctx;
  S = tab->p;
  /* the framer verifies a datagram at least a fragment's header long
   * (tagSize + 5, tagSize TagSz) */
  TESTASSERT(len >= TagSz);
  sender = src[AC_TAG_SENDER];
  if (sender >= N || sender == tab->self)
    return (0);
  halfsiphash(src, len, tab->psk + sender * PSK_HASH_SIZE, computed);
  for (diff = 0, i = 0; i < GATE_SIZE; ++i)
    diff |= mac[i] ^ computed[i];
  wipe(computed, sizeof (computed));    /* the pair's tag over the bytes given */
  return (!diff);
}

/*
 * A message's HMAC, keyed by the slice of the pair's secret: over its tag
 * and its payload, whatever the framer's fields between them, which are
 * the framer's and differ from one end to the other.  The hash takes one
 * run of bytes, so the tag slides over them for the call.
 */
static void
msgMac(
  struct ac *V
 ,unsigned int peer
 ,unsigned char *tag
 ,unsigned int gap
 ,unsigned int len
 ,unsigned char *out
){
  const struct acPar *S;
  unsigned char between[4];

  S = &V->p;
  memcpy(between, tag + TagSz, gap);
  memmove(tag + gap, tag, TagSz);
  Kdf->khmac(KMAC(V, peer), tag + gap, TagSz + len, out);
  memmove(tag, tag + gap, TagSz);
  memcpy(tag + TagSz, between, gap);
}

/* the newest position seat s has named in a proven row, this seat's count */
#define NAMED(V, s) ((V)->rowTick[S->n + (s)])
/* a recover leg (X, this seat) to R at position num, R's own word past it:
 * a correct seat names a position only with a verdict on every member of
 * the one before, so the unit beside the INITIAL is owed it no more.  But
 * for this seat's own value: that unit is R's of X's distribution, what
 * R's record carries a seat behind it with, owed until its HOLDING */
#ifdef AC_TEST
#define LEG_PAST(V, num, X, R) ((X) != (V)->self && (num) < NAMED(V, R) && !((V)->test && (V)->test->sayPast & 1))
#else
#define LEG_PAST(V, num, X, R) ((X) != (V)->self && (num) < NAMED(V, R))
#endif
/* the same word, of the re-send in hand to R, an INITIAL and its unit: an
 * exchange leg's, the unit of a member R has its verdict on, or this
 * seat's own value's where the subset had here left it out, which no seat
 * folds.  A value the subset holds is owed until R's HOLDING, as above.
 * The subset is in hand: R's row proves here only under a name this seat
 * minted at its own fold of every position before it.  The first saying
 * goes all the same: an exchange's cycle ends on every seat's
 * HOLDING (legCycMost), and in a run with no fault a seat may
 * name the next position before it is said */
#define OWED_PAST(V, R) ((V)->eSweep && (V)->eKind == BRACHA87_INITIAL && (V)->eI->num < NAMED(V, R) \
  && ((V)->eCls == AC_CLS_LEG \
   || ((V)->eCls == AC_CLS_DIST && !BKR94ACS_BIT_TST((V)->eI->subset, (V)->self))))
/* a row of seat s, no part, at a record that holds nothing to carry it,
 * naming the position s is at, and no row of its drew a description alone
 * this tick */
#define DESC_AT(V, s) ((V)->rowTick[2 * S->n + (s)])
#define DESC_OWED(V, rx, s, kind, num) ((kind) != BRACHA87_BESIDE && (num) >= NAMED(V, s) \
  && ((rx)->done[2 * BITS(N) + ((s) >> 3)] >> ((s) & 7) & 1) && DESC_AT(V, s) != (V)->ticks + 1)
/* where a row landed: what the sender's word says of where it is, once it
 * is its word */
#define WIN_NONE    0
#define WIN_LIVE    1
#define WIN_RECORD  2
#define WIN_HELD    3

/*
 * The proof, paid only where a message is about to move something: a
 * delivered [tag][0][payload][hmac], len the payload.  A failed
 * proof is a counted discard, as a failed gate is: it says nothing of the
 * seat named, what crossed a Byzantine network being no one's word, and it
 * changes nothing for what comes next under that name.
 */
static int
msgAuth(
  struct ac *V
 ,unsigned char *tag
 ,unsigned int len
 ,unsigned int win
 ,unsigned int num
){
  const struct acPar *S;
  const unsigned char *mac;
  unsigned char computed[AC_HASH_MAX];
  unsigned int from;
  unsigned int i;
  unsigned char diff;

  S = &V->p;
  from = tag[AC_TAG_SENDER];
  ++V->c.authRun;
  msgMac(V, from, tag, 1, len, computed);
  mac = tag + TagSz + 1 + len;
  for (diff = 0, i = 0; i < HmacSz; ++i)
    diff |= mac[i] ^ computed[i];
  wipe(computed, sizeof (computed));    /* the pair's HMAC over the bytes given */
  if (diff) {
    ++V->c.igrAuth;
    ++SEATC(V, from).authBad;
    return (0);
  }
  if (win != WIN_HELD && num > NAMED(V, from))
    NAMED(V, from) = num;
  switch (win) {
  case WIN_LIVE:
    ++SEATC(V, from).live;
    SEATC(V, from).liveTick = V->ticks;
    break;
  case WIN_RECORD:
    ++SEATC(V, from).recorded;
    SEATC(V, from).recordTick = V->ticks;
    break;
  case WIN_HELD:
    SEATC(V, from).heldTick = V->ticks;
    break;
  default:
    break;
  }
  return (1);
}

/*
 * A copy's one reply a sweep of its sender's: what the row has solicited
 * of this seat toward its sender, a bit, 2 ix + kind - ECHO among the
 * legs and, past them, the instances.  A reply is for a sender that has
 * not heard, and a sender's sweep says so once a sweep of its instance's
 * class: an exchange leg's once a leg tick (COPY_LEG), an agreement's
 * once a base tick (COPY_ACS), every other once a tick; what is presented
 * beyond that has no one behind it, whoever sends it.  Made when a
 * position first sees a copy that would be answered, cleared seat by
 * seat as a tick first uses it, an exchange leg's bits as a leg tick
 * does and an agreement's as a base tick does.  This seat's memory
 * refusing it is a reply lost, the sender's next re-send asking again.
 */
static int
copyBudget(
  struct ac *V
 ,struct inst *I
 ,unsigned int to
 ,unsigned int bit
){
  const struct acPar *S;
  unsigned char *row;
  unsigned int rowSz;
  unsigned int b;

  S = &V->p;
  rowSz = RLEG_ROW + (I->rx ? 0 : RACS_ROW);  /* a record's machines are legs alone */
  if (!I->rCopy) {
    if (!(I->rCopy = TESTALLOC(V, AC_MEM_COPY, 0, calloc(N, rowSz))))
      return (0);
    if (!(I->rCopyAt = TESTALLOC(V, AC_MEM_COPY, 1, calloc(3 * N, sizeof (*I->rCopyAt))))) {
      free(I->rCopy);
      I->rCopy = 0;
      return (0);
    }
  }
  row = I->rCopy + to * rowSz;
  if (COPY_ACS(bit)) {
    if (I->rCopyAt[2 * N + to] != V->baseTicks + 1) {
      memset(row + RLEG_ROW, 0, rowSz - RLEG_ROW);
      I->rCopyAt[2 * N + to] = V->baseTicks + 1;
    }
  } else if (I->rCopyAt[N + to] != V->legTicks + 1) {
    memset(row, 0, RLEG_ROW);
    I->rCopyAt[N + to] = V->legTicks + 1;
    I->rCopyAt[to] = V->ticks + 1;
  } else if (I->rCopyAt[to] != V->ticks + 1) {
    /* every bit of the legs' but an exchange leg's: past the N x N, and
     * the value broadcasts alone among them */
    for (b = 2 * N * N; b & 7; ++b)
      row[b >> 3] &= ~(1 << (b & 7));
    memset(row + (b >> 3), 0, RLEG_ROW - (b >> 3));
    for (b = 0; b < N; ++b)
      row[(2 * (b * N + b)) >> 3] &= ~(3 << ((2 * (b * N + b)) & 7));
    I->rCopyAt[to] = V->ticks + 1;
  }
  if (row[bit >> 3] & (1 << (bit & 7)))
    return (0);
  row[bit >> 3] |= 1 << (bit & 7);
#ifdef AC_TEST
  if (V->test)
    V->test->tagMoved = 1;
#endif
  return (1);
}

/*
 * A number for the parity's arithmetic, m x 2^e, m 0 or within [2^30,
 * 2^31): every seat must derive the same table to the bit, on every
 * width of a long and every floating point unit, since an ingress
 * refuses a train whose parity is not the one it derives, so the table
 * is made of integers alone, no intermediate past 32 bits, each result
 * truncated, where a floating point unit rounds by its own width and
 * mode; and an exponent that holds the smallest of the binomial's terms
 * ((1 - p)^256 at p = 0.33 is about 2^-148, its tail's powers far less)
 */
struct sf {
  unsigned long m;
  long e;
};

/* x; past 2^31 its low bits dropped, the truncation every result takes;
 * past 2^32 only where a long is 64 bits, at physics a 32-bit long
 * refuses (the longest train) */
static struct sf
sfU(
  unsigned long x
){
  struct sf r;

  r.m = x;
  r.e = 0;
  if (!x)
    return (r);
  for (; r.m >= 0x80000000UL; ++r.e)
    r.m >>= 1;
  for (; r.m < 0x40000000UL; --r.e)
    r.m <<= 1;
  return (r);
}

/* a x b: the 62-bit product of the mantissas in two words of 32, each
 * partial product under 2^32 and the carry taken by hand, so a 64-bit
 * long holds nothing a 32-bit one drops */
static struct sf
sfMul(
  struct sf a
 ,struct sf b
){
  unsigned long ah;
  unsigned long al;
  unsigned long bh;
  unsigned long bl;
  unsigned long hi;
  unsigned long lo;
  unsigned long x;
  struct sf r;

  if (!a.m || !b.m) {
    r.m = 0;
    r.e = 0;
    return (r);
  }
  ah = a.m >> 16;
  al = a.m & 0xffff;
  bh = b.m >> 16;
  bl = b.m & 0xffff;
  x = ah * bl + al * bh;                /* under 2 x 2^15 x 2^16 */
  lo = (x & 0xffff) << 16;
  hi = ah * bh + (x >> 16);
  x = al * bl;
  if ((lo = (lo + x) & 0xffffffffUL) < x)
    ++hi;
  r.e = a.e + b.e;
  if (hi >= 0x20000000UL) {
    r.m = hi << 1 | lo >> 31;
    r.e += 31;
  } else {
    r.m = hi << 2 | lo >> 30;
    r.e += 30;
  }
  return (r);
}

/* a + b, both at least 0: the smaller's bits below the larger's
 * dropped */
static struct sf
sfAdd(
  struct sf a
 ,struct sf b
){
  struct sf r;

  if (!b.m)
    return (a);
  if (!a.m)
    return (b);
  if (a.e < b.e) {
    r = a;
    a = b;
    b = r;
  }
  r = a;
  if (a.e - b.e < 32
   && (r.m += b.m >> (a.e - b.e)) >= 0x80000000UL) {
    r.m >>= 1;
    ++r.e;
  }
  return (r);
}

/* a / d, d in 1..65535: long division to the mantissa's 31 bits */
static struct sf
sfDiv(
  struct sf a
 ,unsigned long d
){
  unsigned long q;
  unsigned long r;
  struct sf o;

  o.e = a.e;
  if (!(q = a.m))
    return (a);
  r = q % d;
  q /= d;
  for (; q < 0x40000000UL; --o.e) {
    r <<= 1;
    q <<= 1;
    if (r >= d) {
      r -= d;
      q |= 1;
    }
  }
  for (; q >= 0x80000000UL; ++o.e)
    q >>= 1;
  o.m = q;
  return (o);
}

/* a / b, b above 0: the mantissas' quotient by long division to 31
 * bits, every remainder under 2^32 */
static struct sf
sfQuo(
  struct sf a
 ,struct sf b
){
  unsigned long q;
  unsigned long r;
  unsigned int i;
  struct sf o;

  if (!a.m || !b.m)
    return (a);
  for (q = 0, r = a.m, i = 0; i < 31; ++i) {
    q <<= 1;
    if (r >= b.m) {
      r -= b.m;
      q |= 1;
    }
    r <<= 1;
  }
  o.e = a.e - b.e - 30;
  for (; q < 0x40000000UL; --o.e)
    q <<= 1;
  for (; q >= 0x80000000UL; ++o.e)
    q >>= 1;
  o.m = q;
  return (o);
}

/* a < b, both at least 0 */
static int
sfLess(
  struct sf a
 ,struct sf b
){
  if (!a.m || !b.m)
    return (!a.m && b.m);
  return (a.e < b.e || (a.e == b.e && a.m < b.m));
}

/*
 * P(Bin(c, f) > c - need), f the chance one of c trains fails and g its
 * complement, each a tail of the binomial summed apart: the terms of
 * i < need trains through, C(c, i) f^(c - i) g^i, cf C(c, i), f^(c -
 * need + 1) by squaring and a factor of f a term.  0 where none is
 * needed.  The parity's redundancy, for a part and for a row alike
 */
static struct sf
sfTail(
  const struct sf *cf
 ,unsigned int c
 ,unsigned int need
 ,struct sf f
 ,struct sf g
){
  struct sf gp[AC_SEATS];
  struct sf fp;
  struct sf b;
  struct sf x;
  unsigned int i;

  x = sfU(0);
  if (!need)
    return (x);
  gp[0] = sfU(1);
  for (i = 1; i < need; ++i)
    gp[i] = sfMul(gp[i - 1], g);
  fp = gp[0];
  b = f;
  for (i = c - need + 1; i; i >>= 1) {
    if (i & 1)
      fp = sfMul(fp, b);
    b = sfMul(b, b);
  }
  for (i = need; i--;) {
    x = sfAdd(x, sfMul(sfMul(cf[i], fp), gp[i]));
    fp = sfMul(fp, f);
  }
  return (x);
}

/*
 * m and d for one message: m from the parity table (derive's), by the
 * tag's byte and the message's k, or before there is one, in derive's
 * first pass, the shards the steady loss expects to take
 * (rsecFrmParity), and d one datagram's wire time at the declared
 * bandwidth, its IP and UDP headers with it, rounded up so a declared
 * cap always paces.  -d overrides d.  Called for every egress message,
 * and wherever a wait is sized from the physics.
 */
static void
pace(
  const struct acPar *S
 ,const unsigned char *par
 ,unsigned char byte
 ,unsigned int payLen
 ,unsigned int *m
 ,unsigned long *d
){
  unsigned int k;

  payLen += HmacSz;
  k = (payLen + Shard - 1) / Shard;
  TESTASSERT(k >= 1 && k <= 256);
  TESTASSERT(S->lossPct < 100);         /* derive refuses the rest */
  *m = par ? PARITY(par, byte, k) : rsecFrmParity(k, S->lossPct);
  TESTASSERT(k + *m <= 256);            /* the table's every m, and the mean rule's in
                                         * the first pass within PartMax */
  if (ShardDelayUs >= 0)
    *d = ShardDelayUs;
  else {
    unsigned long bits;

    bits = (unsigned long)(IPUDP_HDR + DgramMax - Shard + (payLen + k - 1) / k) * 8 * 1000000;
    *d = bits / BwLimit;
    if (bits % BwLimit)
      ++*d;
  }
}

/*
 * The parity callback both framers ask: the table, by the tag's byte
 * and k
 */
static unsigned int
parityCb(
  void *ctx
 ,const unsigned char *tag
 ,unsigned int k
){
  const struct ac *V;

  V = ctx;
  return (PARITY(V->par, tag[0], k));
}

/* this seat's (initial, v) to r, its unit beside it, not to be said
 * again at this sweep: a message of it still in the framer; or its
 * cadence not yet past where its hold counts from, the tick's a value
 * broadcast's or a recover leg's, a leg tick an exchange leg's */
#define UNITHELD(V, r, us) ((V)->eI->unitIn[UNIT_AT((V)->eCls, (V)->eX, r)] \
  || (us) - (V)->eI->initUs[UNIT_AT((V)->eCls, (V)->eX, r)] < (unsigned long)((V)->eCls == AC_CLS_LEG ? LegTickMs : TickMs) * 1000)

/*
 * A message's last datagram left (rsecFrm.h).  Where it is of this
 * seat's (initial, v), or of its unit, a description alone none, the
 * seat may have all it needs of it only now, so its hold counts again
 * from here: the rest of its cadence, the host's answers and the path's
 * crossings, with the cadence's own send already behind it.  A value
 * broadcast's that left within that send of its saying moves nothing:
 * its hold counted the send already.
 */
static void
egrLeftCb(
  void *ctx
 ,const unsigned char *msg
 ,unsigned long now
){
  struct ac *V;
  const unsigned char *tag;
  struct inst *I;
  struct tnod kn;
  struct tnod *tn;
  unsigned int cls;
  unsigned int at;
#ifdef AC_TEST
  unsigned int i;
#endif

  V = ctx;
  tag = msg + 2;
  cls = AC_TAG_CLASS(tag[0]);
  if (cls == AC_CLS_ACS || tag[AC_TAG_INIT] != V->self || tag[AC_TAG_BA] >= V->p.n
   || (AC_TAG_KIND(tag[0]) != BRACHA87_INITIAL && (AC_TAG_KIND(tag[0]) != BRACHA87_BESIDE || AC_TAG_VALUE(tag[0]) == AC_PART_DESC)))
    return;
#ifdef AC_TEST
  if (V->test) {
    i = V->test->goneN++ % (sizeof (V->test->gone) / sizeof (V->test->gone[0]));
    memcpy(V->test->gone[i].key, tag + AC_TAG_NAME, sizeof (V->test->gone[i].key));
    V->test->gone[i].cls = cls;
    V->test->gone[i].x = tag[AC_TAG_BA];
    V->test->gone[i].to = msg[1];
    V->test->gone[i].at = now;
  }
#endif
  /* its position: live, or a record's machines; or let go since */
  kn.k0 = tag[AC_TAG_NAME];
  kn.key = tag + AC_TAG_NAME + 1;
  kn.seq = 0;
  if ((tn = tLow(&V->liveName, &kn)) && !tCmp(&V->liveName, &kn, tn))
    I = tn->own;
  else if (!(tn = tLow(&V->recName, &kn)) || tCmp(&V->recName, &kn, tn) || !(I = ((struct recIx *)tn->own)->kept))
    return;
  {
    const struct acPar *S;
    unsigned long from;

    S = &V->p;
    at = UNIT_AT(cls, tag[AC_TAG_BA], msg[1]);
    if (I->unitIn[at])
      --I->unitIn[at];
    from = now - (cls == AC_CLS_LEG ? V->legTalkUs : V->talkUs);
    if (from - I->initUs[at] <= ~0UL / 2)
      I->initUs[at] = from;
  }
}

/*
 * One message to one recipient: self is a local hand-back onto the
 * queue (never a BESIDE: self feeds its own BESIDE where it needs one),
 * every other the message held in the seat's buffer, its length in
 * hold, for the pass to Put to the egress framer; a re-send under a
 * tag the framer still holds is none, nothing held.  The position is
 * named by its name, the chain hash before it; inst is this seat's own
 * count of it, which the hand-back routes by.  The wire boundary,
 * called from every send.
 */
static void
emit(
  struct ac *ctx
 ,unsigned int inst
 ,const unsigned char *name
 ,unsigned int dest
 ,unsigned char byte
 ,unsigned char ba
 ,unsigned char round
 ,unsigned char initiator
 ,const unsigned char *payload
 ,unsigned int payLen
 ,unsigned int *hold
){
  const struct acPar *S;
  unsigned char *p;
  unsigned int addrLen;
  unsigned int m;
  unsigned long d;

  S = &ctx->p;
  if (dest == ctx->self) {
    struct msg *qm;

    if (ctx->qTail >= ctx->qCap) {
      struct msg *grown;
      unsigned int c;

      /* doubled, unless the count wraps */
      if ((c = 2 * ctx->qCap) <= ctx->qCap
       || !(grown = TESTALLOC(ctx, AC_MEM_Q, 0, realloc(ctx->q, c * sizeof (*ctx->q))))) {
        ++ctx->c.qDrop;
        return;
      }
      ctx->q = grown;
      ctx->qCap = c;
#ifdef AC_TEST
      if (ctx->test)
        ++ctx->test->qGrown;
#endif
    }
    qm = &ctx->q[ctx->qTail++];
    qm->inst = inst;
    qm->byte = byte;
    qm->process = ba;
    qm->round = round;
    qm->initiator = initiator;
    if (payLen >= CommitSz)
      memcpy(qm->v, payload, CommitSz);
    return;
  }
  ctx->putAt = (ctx->eSweep ? AC_SAID_SWEEP : ctx->eOne ? AC_SAID_REPLY : AC_SAID_FIRST) * 16 + AC_TAG_CLASS(byte) * 4 + AC_TAG_KIND(byte);
  pace(S, ctx->par, byte, payLen, &m, &d);
  addrLen = 1;                        /* the framer's address: the destination seat */
  p = ctx->obuf;
  *p++ = addrLen;
  *p++ = dest;
  *p++ = byte;
  *p++ = ba;
  *p++ = round;
  *p++ = initiator;
  *p++ = ctx->self;
  memcpy(p, name, CommitSz);
  p += CommitSz;
  *p++ = (d >> 24) & 0xff;
  *p++ = (d >> 16) & 0xff;
  *p++ = (d >> 8) & 0xff;
  *p++ = d & 0xff;
  if (payLen)
    memcpy(p, payload, payLen);
#ifdef AC_TEST
  /* the harness's seat may rewrite the tag and the payload's copy,
   * shorten it, or lengthen it within the message's room, before they
   * are authenticated as this seat's own */
  if (ctx->test && ctx->test->egress) {
    int nl;

    if ((nl = ctx->test->egress(ctx->test->ctx, ctx->eActive && ctx->eI && ctx->eI->rx ? 0 : inst, dest, ctx->obuf + 2, p, payLen)) < 0)
      return;
    payLen = nl;
    TESTASSERT(payLen <= PartMax);
  }
#endif
  /* the tag to dest still in the framer with none of it gone, or
   * taken again already, is that message still to go, a re-send the
   * same bytes that the framer takes as said: its stop's turn taken, no
   * proof made for it and nothing held, so the talk goes on to what it
   * says next.  One with a shard gone the Put takes as its copy again
   * (rsecFrm.h), so the receiver meets a repeat and answers it; but at
   * a sweep, which says again only for want of a word, and the want
   * says nothing while the message is still on its way out */
  if ((ctx->eSweep && rsecFrmEgrHas(&ctx->egr, ctx->obuf)) || rsecFrmEgrAgain(&ctx->egr, ctx->obuf)) {
    ctx->flGo = 1;
    return;
  }
  msgMac(ctx, dest, ctx->obuf + 2, 4, payLen, p + payLen);
#ifdef AC_TEST
  if (ctx->test && ctx->test->badMac)
    p[payLen] ^= 1;
  if (ctx->test && ctx->test->noMac) {
    *hold = 1 + addrLen + TagSz + 4 + payLen;
    return;
  }
#endif
  *hold = 1 + addrLen + TagSz + 4 + payLen + HmacSz;
}

/*
 * What a part is laid out from: this seat's own distribution of a
 * position (own set: every recipient's leaf, proofs and shard) or its
 * held unit of X (one leaf's), read from the live position or from a
 * record; sig0 and sig1 are the test build's two-faced signatures, to
 * seat 0 alone, 0 otherwise.
 */
struct part {
  const unsigned char *sig;
  const unsigned char *sig0;
  const unsigned char *sig1;
  const unsigned char *apex1;         /* -f 14: seat 0's leaf masks under it */
  const unsigned char *apex;
  const unsigned char *succ;
  const unsigned char *origHash;
  const unsigned char *sssRoot;
  const unsigned char *rsecRoot;
  const unsigned char *leaf;          /* own: R x MVAL_LEN; else the one clear [seed][share] */
  const unsigned char *sssPf;         /* own: R x PfSz; else one */
  const unsigned char *rsecPf;
  const unsigned char *shard;         /* own: R x shardLen; else one */
  unsigned int shardLen;
  unsigned char kind;
  unsigned char end;
  unsigned char own;
};

/*
 * Lay out one part of a unit for recipient j into b, and return its
 * length: for the sign part the signed header (orig_hash, both roots --
 * the apex recomputes from it), the signature, the masked [seed][share]
 * and the proofs, and for the data part the shard alone.  u->own: this
 * seat's own distribution's unit to j (the leaf j's, masked under
 * PSK(self, j) in the DIST domain with the recipient's leaf as the
 * index).  Otherwise this seat's exchange unit of X to j (its held
 * leaf, re-masked under PSK(self, j) in the EXCH domain with the
 * SENDER's leaf as the index).  The same header, signature, shard and
 * proofs ride in both; only the mask tells them apart, and the two
 * domains are what keep one key step from serving both keystreams.  For
 * a rotation the sign part is its successor key and the signature, for
 * a noop the signature alone, and neither has a data part.  The crypto
 * boundary, called beside every INITIAL this seat sends, a live leg's
 * or one a record's machines started again.
 */
static unsigned int
unitPut(
  const struct acPar *S
 ,const struct part *u
 ,unsigned int self
 ,unsigned int x
 ,unsigned int j
 ,const unsigned char *ikm   /* this position's mask key with j */
 ,unsigned int part
 ,unsigned char *b
){
  unsigned char *p;
  unsigned int leaf;

  p = b;
  if (part == AC_PART_DATA) {
    if (u->own) {
      leaf = LEAF(x, j);
      memcpy(p, u->shard + leaf * u->shardLen, u->shardLen);
    } else
      memcpy(p, u->shard, u->shardLen);
    return (u->shardLen);
  }
  /* a rotation: its successor key and the signature; a noop: the
   * signature alone; either carrying the end, the end's byte after */
  if (u->kind) {
    if (u->kind == AC_ROTATION) {
      memcpy(p, u->succ, SignSz);
      p += SignSz;
    }
    memcpy(p, u->sig, SigLen);
    p += SigLen;
    if (u->end)
      *p++ = END_MARK;
    return (p - b);
  }
  if (u->own && u->sig0 && j == 0) {
    /* -f 7: to seat 0, the apex in a rotation's shape -- the apex's
     * first key width where the successor key rides, zeros past it,
     * and the slot 0 signature over the apex */
    memset(p, 0, SignSz);
    memcpy(p, u->apex, CommitSz < SignSz ? CommitSz : SignSz);
    p += SignSz;
    memcpy(p, u->sig0, SigLen);
    p += SigLen;
    return (p - b);
  }
  memcpy(p, u->origHash, CommitSz);
  p += CommitSz;
  memcpy(p, u->sssRoot, CommitSz);
  p += CommitSz;
  memcpy(p, u->rsecRoot, CommitSz);
  p += CommitSz;
  /* -f 8, 10, 15: seat 0's copy under the second signature */
  memcpy(p, u->own && u->sig1 && j == 0 ? u->sig1 : u->sig, SigLen);
  p += SigLen;
  if (u->own) {
    leaf = LEAF(x, j);
    memcpy(p, u->leaf + leaf * MVAL_LEN, MVAL_LEN);
    mask(S, ikm, u->apex1 && j == 0 ? u->apex1 : u->apex, DOM_DIST, leaf, p, MVAL_LEN);
    p += MVAL_LEN;
    memcpy(p, u->sssPf + leaf * PfSz, PfSz);
    p += PfSz;
    memcpy(p, u->rsecPf + leaf * PfSz, PfSz);
    p += PfSz;
  } else {
    leaf = LEAF(x, self);
    memcpy(p, u->leaf, MVAL_LEN);
    mask(S, ikm, u->apex, DOM_EXCH, leaf, p, MVAL_LEN);
    p += MVAL_LEN;
    memcpy(p, u->sssPf, PfSz);
    p += PfSz;
    memcpy(p, u->rsecPf, PfSz);
    p += PfSz;
  }
  return (p - b);
}

/*
 * A sign part's shape, by its length: a noop's signature, a rotation's
 * successor key and signature, each with the end's byte after it where
 * the value carries the end, or a payload's fixed part.  The value it
 * recomputes under key k at offset o: the key and offset, then what the
 * shape carries, the end's byte last where e, the shape's SHAPE_END,
 * says it carries one.
 */
#define SHAPE_OK(l)  ((l) == SigLen || (l) == SigLen + 1 || (l) == SignSz + SigLen \
                      || (l) == SignSz + SigLen + 1 || (l) == UnitFixed)
#define SHAPE_END(l) ((l) == SigLen + 1 || (l) == SignSz + SigLen + 1)
#define SHAPE_SIG(l) ((l) == UnitFixed ? 3 * CommitSz : (l) >= SignSz + SigLen ? SignSz : 0)
#define SHAPE_APEX(k, o, p, l, e, a) ((l) == UnitFixed \
  ? apexBuf(S, (k), (o), (p), CommitSz, (p) + 2 * CommitSz, CommitSz, (p) + CommitSz, CommitSz, (a)) \
  : (l) >= SignSz + SigLen \
  ? apexBuf(S, (k), (o), (p), SignSz, EndMark, (e), 0, 0, (a)) \
  : apexBuf(S, (k), (o), EndMark, (e), 0, 0, 0, 0, (a)))

/*
 * The receive gates over the sign part of one unit of X's distribution
 * for leaf 'leaf' (the recipient's on a distribute unit, the sender's
 * on an exchange unit), masked under ikm in domain dom.  Returns
 * AC_UNIT_OK with d filled -- the signature stays in u, where the shape
 * puts it, and the caller copies it -- or the gate that refused it,
 * AC_UNIT_MEM where this seat's memory refused the judgment.  The gates
 * are the head comment's (THE CRYPTOGRAPHY, receive); here the value is
 * recomputed under each of X's two roots in the book in turn, where
 * cryptoMule's book holds one, and which root signed it is what the
 * value says, not what the part says.  The slot it was made at must be
 * the kind's: 0 the rotation's, any other a payload's or a noop's.  The
 * shard's gate runs where the shard is in hand (unitIn).  The crypto
 * boundary, called for every sign part that lands and is neither a
 * duplicate nor refused for its value unchecked, its shape and its
 * signature's structure -- its size and its offset -- read by the
 * caller already: mlsEwSz fails only where mlsEgSz does (mls.c).
 */
static unsigned int
unitCheck(
  const struct ac *V
 ,const unsigned char *root         /* X's key at the instance */
 ,const unsigned char *rootNext     /* X's installed successor there, or 0 */
 ,unsigned int leaf
 ,unsigned char dom
 ,const unsigned char *ikm
 ,const unsigned char *u
 ,unsigned int ul
 ,struct dist *d
){
  const struct acPar *S;
  const unsigned char *sig;
  const unsigned char *mval;
  const unsigned char *sssProof;
  const unsigned char *rsecProof;
  unsigned char pts[256];
  unsigned char dg[AC_HASH_MAX];      /* the value's sign hash, what the key signed */
  unsigned char *wa;
  unsigned char *vf;
  const unsigned char *p;
  const unsigned char *cand;          /* the root the value is tried under */
  unsigned int ew;
  unsigned int r;

  S = &V->p;
  r = N - 1;
  mval = sssProof = rsecProof = 0;
  d->shard = 0;
  d->shardLen = 0;
  TESTASSERT(SHAPE_OK(ul) && (!SHAPE_END(ul) || u[ul - 1] == END_MARK));
  d->end = SHAPE_END(ul);
  if (ul == SigLen || ul == SigLen + 1) {
    /* [signature]: a noop, over the hash of the signing key and slot,
     * and the end's byte where it carries the end */
    memset(d->origHash, 0, CommitSz);
    memset(d->sssRoot, 0, CommitSz);
    memset(d->rsecRoot, 0, CommitSz);
    memset(d->succ, 0, SignSz);
    d->kind = AC_NOOP;
    sig = u;
  } else if (ul == SignSz + SigLen || ul == SignSz + SigLen + 1) {
    /* [successor key][signature]: a rotation, over the hash of the
     * signing key, the slot and the successor, and the end's byte where
     * it carries the end */
    memset(d->origHash, 0, CommitSz);
    memset(d->sssRoot, 0, CommitSz);
    memset(d->rsecRoot, 0, CommitSz);
    memcpy(d->succ, u, SignSz);
    d->kind = AC_ROTATION;
    sig = u + SignSz;
  } else {
    /* the payload's sign part: the signed header, the signature, the
     * masked [seed][share], both proofs */
    memset(d->succ, 0, SignSz);
    memcpy(d->origHash, u, CommitSz);
    memcpy(d->sssRoot, u + CommitSz, CommitSz);
    memcpy(d->rsecRoot, u + 2 * CommitSz, CommitSz);
    d->kind = 0;
    sig = u + 3 * CommitSz;
    mval = sig + SigLen;
    sssProof = mval + MVAL_LEN;
    rsecProof = sssProof + PfSz;
  }
  TESTASSERT(mlsEgSz(SignH, sig, SigLen) == SigLen);
  ew = mlsEwSz(SignH, sig, SigLen);
  TESTASSERT(ew);
  if (!(wa = TESTALLOC(V, AC_MEM_UNIT, 0, malloc(ew))))
    return (AC_UNIT_MEM);
  /* the offset first, from the signature's structure: the value is
   * recomputed at it, so the value commits the slot that signed it */
  ew = mlsEgOf(SignH, sig, SigLen);
  TESTASSERT(ew);
  d->off = ew - 1;
  /* slot 0 is the rotation's and no payload's or noop's */
  if ((d->kind == AC_ROTATION) != !d->off) {
#ifdef AC_TEST
    if (V->test)
      ++V->test->slotKind;
#endif
    free(wa);
    return (AC_UNIT_SIG);
  }
  /* the value, under each of X's two roots in turn: the root first in
   * the preimage, the offset after it, then what the part carries; the
   * signature must extract that value to the same root, so the value
   * commits the context that signed it */
  cand = root;
  d->underNext = 0;
  for (;;) {
    if (TESTCALL(V, AC_MEM_UNIT, 8, -1, d->kind == AC_NOOP
        ? apexBuf(S, cand, d->off, EndMark, d->end, 0, 0, 0, 0, d->apex)
        : d->kind == AC_ROTATION
        ? apexBuf(S, cand, d->off, d->succ, SignSz, EndMark, d->end, 0, 0, d->apex)
        : apexBuf(S, cand, d->off, d->origHash, CommitSz, d->rsecRoot, CommitSz, d->sssRoot, CommitSz,
                  d->apex))) {
      free(wa);
      return (AC_UNIT_MEM);
    }
    /* the extractors' arguments are this seat's and well formed, so a 0
     * is the hash allocator's refusal: this seat's memory, no judgment */
    if (!(p = TESTCALL(V, AC_MEM_UNIT, 9, 0, mlsExtract(&MlsPlug, wa, SIGN_DG(d->apex, dg), sig)))) {
      free(wa);
      return (AC_UNIT_MEM);
    }
    if (!memcmp(p, cand, SignSz))
      break;
    if (d->underNext || !rootNext) {
      free(wa);
      return (AC_UNIT_SIG);
    }
    cand = rootNext;
    d->underNext = 1;
  }
  free(wa);
  if (!mval) {
    memset(d->unit, 0, MVAL_LEN);
    memset(d->sssProof, 0, PfSz);       /* no proofs: the record copies them all the same */
    memset(d->rsecProof, 0, PfSz);
    d->scp = d->ocp = 0;
    return (AC_UNIT_OK);
  }
  memcpy(d->unit, mval, MVAL_LEN);
  mask(S, ikm, d->apex, dom, leaf, d->unit, MVAL_LEN);
  geometry(S, d->unit, N, pts);
  d->scp = pts[0];
  d->ocp = pts[1 + leaf];
  wipe(pts, sizeof (pts));
  if (!(vf = TESTALLOC(V, AC_MEM_UNIT, 1, malloc(sssMkVfSz(CommitH)))))
    return (AC_UNIT_MEM);
  if (!(p = TESTCALL(V, AC_MEM_UNIT, 10, 0, sssMkExtract(&SssPlug, d->scp, d->ocp, d->unit, MVAL_LEN, leaf, r,
                         sssProof, vf)))) {
    free(vf);
    return (AC_UNIT_MEM);
  }
  if (memcmp(p, d->sssRoot, CommitSz)) {
    free(vf);
    return (AC_UNIT_SSS);
  }
  free(vf);
  memcpy(d->sssProof, sssProof, PfSz);
  memcpy(d->rsecProof, rsecProof, PfSz);
  return (AC_UNIT_OK);
}

/*------------------------------------------------------------------------*/
/*  The seat.                                                             */
/*------------------------------------------------------------------------*/

/* a part of X's own broadcast under a record: its unit, of a member the
 * position agreed, that this seat lacks, however late.  The record takes it, so
 * this seat can carry it to a seat that comes to need it */
#define LATE_UNIT(k, x) ((k)->hasVal[x] && BKR94ACS_BIT_TST((k)->subset, x) && !(k)->dist[x].held)

/* the same asked of a record with no machines to ask, of a member x, not this
 * seat, and of the part in hand, so a sign part it holds buys nothing: a unit
 * its dealer still re-sends is as late with them gone */
static int
recLacks(
  const struct ac *V
 ,const struct recIx *rx
 ,unsigned int x
 ,unsigned int part
){
  const struct acPar *S;
  const unsigned char *r;
  const unsigned char *mp;
  unsigned int m;

  S = &V->p;
  r = V->rec + rx->off;
  TESTASSERT(part <= AC_PART_DATA);     /* a DIST part's value, value & 2 refused before */
  if (!BKR94ACS_BIT_TST(r + REC_SUBSET, x))
    return (0);
  TESTASSERT(r[REC_HASVAL + (x >> 3)] & (1 << (x & 7)));  /* a record holds every member's value */
  for (mp = r + REC_HDR, m = GET16(r + REC_MEMB); m; --m) {
    if (mp[RM_SEAT] == x)
#ifdef AC_TEST
    {
      if (V->test && part == AC_PART_DATA && mp[RM_KIND])
        ++V->test->recDataNone;
#endif
      return (part == AC_PART_DATA && !mp[RM_KIND] && !GET32(mp + RM_SHLEN));
#ifdef AC_TEST
    }
#endif
    mp += RM_HDR + SigLen + RM_BODY(mp[RM_KIND], mp[RM_SEAT] == V->self, GET32(mp + RM_SHLEN));
  }
  return (1);
}

/*
 * Whether a fragment's message would move nothing here, from its tag alone,
 * ahead of the framer's entry and decode: the same question as the arrival's
 * below, about the same state, the seat's own, which only proven words move,
 * so it can refuse and it can tell nothing to anyone.  Where the answer needs
 * the bytes, a reply is owed, or the tag would not pass the arrival's gates,
 * the fragment goes on and the arrival judges it: an (initial, v), which is
 * another value's to differ; a part of a unit not whole under the agreed value,
 * since a name is not an identity; a row its machine would reply to and has
 * not this tick (copyBudget, spent only where it is said); a row held ahead; a
 * row a record with nothing to carry answers with its description (DESC_OWED).
 */
#define TAG_PASS     0
#define TAG_ROW      1                  /* a machine here holds it */
#define TAG_STOPPED  2                  /* its machine is at its abandon */
#define TAG_RECORD   3                  /* under a record, nothing owed its sender */
#define TAG_END      4                  /* past the chain's end */
#define TAG_UNIT     5                  /* a part of a unit whole under the agreed value */

static unsigned int
tagDecide(
  struct ac *V
 ,const unsigned char *tag
){
  const struct acPar *S;
  struct inst *I;
  struct gate *g;
  const struct bracha87Fig1 *rowF;
  const unsigned char *name;
  struct recIx *rx;
  struct tnod kn;
  struct tnod *tn;
  unsigned int from;
  unsigned int kind;
  unsigned int value;
  unsigned int cls;
  unsigned int ann;
  unsigned int x;
  unsigned int s;
  unsigned int round;
  unsigned int idx;
  unsigned int bit;
  int uDist;

  S = &V->p;
  from = tag[AC_TAG_SENDER];
  kind = AC_TAG_KIND(tag[0]);
  value = AC_TAG_VALUE(tag[0]);
  cls = AC_TAG_CLASS(tag[0]);
  ann = AC_TAG_TO_ANN(tag[0]);
  x = tag[AC_TAG_BA];
  s = tag[AC_TAG_INIT];
  round = tag[AC_TAG_ROUND];
  name = tag + AC_TAG_NAME;
  TESTASSERT(from < N && from != V->self);  /* the gate keys on the sender byte */
  if (x >= N || kind == BRACHA87_INITIAL
   || (AC_TAG_ANN(tag[0]) && kind != BRACHA87_READY && kind != BRACHA87_ECHO)
   || (kind == BRACHA87_ECHO && (AC_TAG_ANN(tag[0]) & 2))
   || (value && kind != BRACHA87_READY && kind != BRACHA87_BESIDE && cls != AC_CLS_ACS))
    return (TAG_PASS);
  switch (cls) {
  case AC_CLS_ACS:
    if (round < 1 || round > Rounds || s >= N || kind == BRACHA87_BESIDE)
      return (TAG_PASS);
    break;
  case AC_CLS_DIST:
    if (round || s != x || (value & 2) || (kind == BRACHA87_BESIDE && from != x))
      return (TAG_PASS);
    break;
  case AC_CLS_LEG:
    if (round || s == x || s >= N
     || (kind == BRACHA87_BESIDE ? value > AC_PART_DATA || from != s || x == V->self : (value & 2)))
      return (TAG_PASS);
    break;
  case AC_CLS_RCV:
    if (round >= N || s >= N || s == round || (from != s && from != round)
     || (V->self != s && V->self != round) || x == round
     || (kind == BRACHA87_BESIDE ? value > AC_PART_DESC || from != s : (value & 2)))
      return (TAG_PASS);
    break;
  }
  kn.k0 = name[0];
  kn.key = name + 1;
  kn.seq = 0;
  if ((tn = tLow(&V->liveName, &kn)) && !tCmp(&V->liveName, &kn, tn))
    I = tn->own;
  else {
    rx = 0;
    if ((tn = tLow(&V->recName, &kn)) && !tCmp(&V->recName, &kn, tn))
      rx = tn->own;
    if (END_SHUT(V) && (!rx || !rx->kept))
      return (TAG_END);
    if (!rx)
      return (TAG_PASS);
    I = rx->kept;
    if (cls == AC_CLS_RCV) {
      if (!I)
        return (TAG_RECORD);
    } else if ((GET32(V->rec + rx->off + REC_NUM) < NAMED(V, from)
             || (rx->done[from >> 3] >> (from & 7) & 1))
            && !(kind == BRACHA87_BESIDE
              && (I ? (I->srch[x].kept && !I->srch[x].reported) || (cls == AC_CLS_DIST && LATE_UNIT(I, x))
                    : cls == AC_CLS_DIST && recLacks(V, rx, x, value))))
      return (DESC_OWED(V, rx, from, kind, GET32(V->rec + rx->off + REC_NUM)) ? TAG_PASS : TAG_RECORD);
    if (!I || !I->loaded || cls != AC_CLS_RCV)
      return (TAG_PASS);
  }
  idx = from;
  g = 0;
  switch (cls) {
  case AC_CLS_ACS:
    if (I->acsAbandoned)
      return (TAG_PASS);
    TESTASSERT(I->a);                   /* a live position's, made at its launch */
    rowF = bkr94acsInstance(I->a, x, s, round);
    bit = 8 * RLEG_ROW + 2 * (round * N * N + x * N + s);
    break;
  case AC_CLS_DIST:
    if (I->acsAbandoned)
      return (TAG_PASS);
    TESTASSERT(I->a);                   /* a live position's, made at its launch */
    rowF = bkr94acsInstance(I->a, x, x, 0);
    bit = 8 * RLEG_ROW + 2 * (x * N + x);
    break;
  default:
    if (cls == AC_CLS_RCV) {
      g = s == V->self ? &ROUT(I, x, round) : &RIN(I, x, s);
      idx = FIDX(from, s);
    } else
      g = &LEG(I, x, s);
    rowF = g->f;
    bit = 2 * (g - I->leg);
    break;
  }
  if (kind == BRACHA87_BESIDE) {
    /* whole under the agreed value, anything more under this tag is the
     * same bytes or refused: all that is left is the reply of dupPart */
    if (value == AC_PART_DESC || !I->hasVal[x])
      return (TAG_PASS);
    uDist = cls == AC_CLS_DIST || (cls == AC_CLS_RCV && x == s);
    if (uDist
        ? !I->dist[x].held || !VALMATCH(VAL(I, x), &I->dist[x])
        : !EXCH(I, x, LEAF(x, s)).held || !VALMATCHX(VAL(I, x), &EXCH(I, x, LEAF(x, s))))
      return (TAG_PASS);
    if (cls == AC_CLS_DIST ? !I->dist[x].fedBeside : g->fed == FED_NONE)
      return (TAG_UNIT);
    if (cls != AC_CLS_DIST && g->fed != FED_BOTH)
      return (TAG_PASS);
    goto budget;
  }
  if (!rowF || !bracha87Fig1Duplicate(rowF, kind, idx, ann))
    return (TAG_PASS);
  if (bracha87Fig1State(rowF) & BRACHA87_F1_ABANDONED)
    return (TAG_STOPPED);
  if (kind == BRACHA87_ECHO || (ann & BRACHA87_ANN_RECEIVED))
    return (TAG_ROW);
  bit += kind == BRACHA87_READY;
budget:
  /* what is spent is said in this tick, an exchange leg's in this leg
   * tick and an agreement's in this base tick, so nothing is owed a copy */
  if (!I->rCopy || (COPY_ACS(bit) ? I->rCopyAt[2 * N + from] != V->baseTicks + 1
                    : COPY_LEG(bit) ? I->rCopyAt[N + from] != V->legTicks + 1 : I->rCopyAt[from] != V->ticks + 1)
   || !(I->rCopy[from * (RLEG_ROW + (I->rx ? 0 : RACS_ROW)) + (bit >> 3)] & (1 << (bit & 7))))
    return (TAG_PASS);
  return (kind == BRACHA87_BESIDE ? TAG_UNIT : TAG_ROW);
}

/* the framer's question, counted as the arrival counts it: once a
 * message, since the framer asks once a train, of whichever fragment
 * comes first, and marks a train refused */
static int
tagOkCb(
  void *ctx
 ,const unsigned char *tag
 ,unsigned int si
){
  struct ac *V;
  unsigned int from;
  unsigned int rc;

  (void)si;
  V = ctx;
#ifdef AC_TEST
  if (V->test && V->test->tagAudit)
    return (1);
#endif
  if (!(rc = tagDecide(V, tag)))
    return (1);
  from = tag[AC_TAG_SENDER];
  if (AC_TAG_KIND(tag[0]) == BRACHA87_BESIDE && (rc == TAG_RECORD || rc == TAG_END))
    ++V->c.routedUnit;
  switch (rc) {
  case TAG_END:
    ++V->c.endRefused;
    break;
  case TAG_STOPPED:
    ++V->c.copy;
    break;
  case TAG_RECORD:
    ++V->c.recorded;
    ++V->c.copy;
    ++SEATC(V, from).resent;
    break;
  case TAG_UNIT:
    if (AC_TAG_CLASS(tag[0]) == AC_CLS_DIST) {
      ++V->c.inDunit;
      ++V->c.dupDunit;
    } else {
      ++V->c.inXunit;
      ++V->c.dupXunit;
    }
    ++V->c.copy;
    ++SEATC(V, from).resent;
    break;
  default:
    ++V->c.copy;
    ++SEATC(V, from).resent;
    break;
  }
  return (0);
}

/* where the regions return to */
#define SITE_ARRIVAL   0
#define SITE_HANDBACK  1
#define SITE_SWEEP     2
#define SITE_BESIDE    3
#define SITE_LAUNCH    4
#define SITE_DISPATCH  5
#define SITE_OWN       6
#define SITE_RCV       7
#define SITE_UNIT      8

/* where the pass is */
#define SW_IDLE  0
#define SW_ACS   1
#define SW_F1    2

/* what an instance has taken and not yet said: the kind's bit, and for
 * an ACS row the value it goes out under, two bits a kind */
#define OWED(kind)       (1 << (kind))
#define OWED_VAL(kind)   (4 + 2 * (kind))
#define OWED_KINDS       7

/*
 * One seat's run, entered by the caller's calls: EV_GO at the go, the
 * launch of position 1; EV_INPUT with a datagram, which the ingress
 * framer takes and whose completed messages are read as arrivals;
 * EV_WORK, the pass: what the egress framer has due to the caller's
 * send, the held message to the framer, the tick when due, and the work
 * the events left.  The seat's frame across calls is in V; what follows
 * is one call's.
 */
/*
 * Seat j's own word that nothing more is owed it from this seat at this
 * record's position: HOLDING on a recover leg of every member this seat
 * can carry it now, the unit and the description, and none its memory
 * refused.  Nothing else says so: a recover leg of j's own says it folded
 * the position, and a seat held at its launch gate, a member short, runs
 * those too; an exchange leg's HOLDING is of a unit, with no description
 * beside it, and a seat that missed the agreement holds those too.
 */
static int
recHeard(
  struct ac *V
 ,struct inst *I
 ,unsigned int j
){
  const struct acPar *S;
  unsigned int run;
  unsigned int i;

  S = &V->p;
  TESTASSERT(j != V->self);             /* its callers: evFrom, a loop past self */
  if (I->rcvMem)
    return (0);
  for (run = 0, i = 0; i < N; ++i) {
    TESTASSERT(!BKR94ACS_BIT_TST(I->subset, i) || I->hasVal[i]);  /* a member's value, from the subset */
    if (!BKR94ACS_BIT_TST(I->subset, i) || i == j || !I->dist[i].held
     || !VALMATCH(VAL(I, i), &I->dist[i]))
      continue;
    if (!ROUT(I, i, j).f || !bracha87Fig1Holder(ROUT(I, i, j).f, 1))
      return (0);
    ++run;
  }
  return (run != 0);
}

/* the arrival's proof, once, at the first thing it would move */
#define AUTHED() (evAuth || (evAuth = msgAuth(V, evTag, evLen, evWin, evNum)))

static void
seat(
  struct ac *V
 ,unsigned int ev
 ,const unsigned char *dgram
 ,unsigned int dlen
 ,unsigned long nowUs
){
  const struct acPar *S;
  unsigned char f1out[BRACHA87_FIG1_OUT];
  unsigned char dh[AC_HASH_MAX];      /* a recover leg's description's hash */
  unsigned char sDg[AC_HASH_MAX];     /* the digest a key of this seat's signs */
  const unsigned char *dg;
  unsigned long us;                   /* now, the framers' clock */
  unsigned long pw;                   /* a message's wire time */
  unsigned int putSite;
  unsigned int dgl;
  unsigned int rpN;                   /* rows held ahead replayed in this call */
  int lMem;                           /* this call's memory refused a step of the seat's own:
                                       * none is taken again in it */
  int pr;
#ifdef AC_TEST
  unsigned int pAnew;
#endif
  unsigned char adr[2];
  unsigned int i;
  unsigned int j;
  /* the event in hand: an arrival or a hand-back */
  unsigned int evCls;
  unsigned int evKind;
  unsigned int evX;
  unsigned int evS;
  unsigned int evFrom;
  unsigned int evRound;
  unsigned int evValue;
  unsigned int evAnnot;               /* a READY's BRACHA87_ANN_* bits */
  unsigned int evIdx;                 /* the sender as the figure indexes it: the seat */
  const unsigned char *evPl;
  unsigned int evLen;
  unsigned int evEnd;                 /* a sign part's end, once its shape is valid */
  unsigned int dispatchSite;
  struct gate *g;                     /* the instance whose actions runF1 runs */
  unsigned int fCls;
  unsigned int fX;
  unsigned int fS;
  unsigned int nout;
  unsigned int f1site;
  const unsigned char *uAp;           /* a unit whole here: its apex, */
  unsigned int uS;                    /* the S of the legs naming it, */
  unsigned int uIdx;                  /* the BESIDE's from at the leg in hand, */
  unsigned int uNext;                 /* the legs fed so far */
  int uOwn;                           /* X's own to this seat: the ACS's broadcast of X last */
  unsigned long recLen;               /* recRoom: the record's length, room at the head for it */
  unsigned long recNeed;
  unsigned int recMemb;
  unsigned int recSite;
  /* the ACS actions runAcs runs */
  unsigned int nacts;
  unsigned int rpIx;                  /* replyAdd: the reply, the leg's index among the 3N^2
                                       * or the ACS instance's, (ba N + q)(Rounds + 1) + k, */
  unsigned int rpTo;
  unsigned int rpSite;                /* and where it returns to */
  const struct bracha87Fig1 *rpF;     /* answerNext: the instance whose
                                       * ready senders are owed its ready */
  struct inst *lI;                    /* the launch's gate: the last position folded, */
  unsigned int lw;                    /* its index among the live and kept, */
  unsigned int lj;                    /* and a member of its subset */
  unsigned int rb;                    /* its bit in its seat's row */
  unsigned int lgBit;                 /* a leg made again: its first reply bit, */
  unsigned int lgTo;                  /* and the seat each row of them is owed */
  unsigned char rpGate;
  unsigned char rpKind;
  unsigned char rpVal;
  unsigned int acsSite;
  unsigned int aqBa;                  /* the ACS instance an input fed, N for none */
  unsigned int aqQ;
  unsigned int aqK;
  /* the regions' own cursors: a region is entered from inside loops */
  unsigned int ra;
  unsigned int rj;
  const struct bkr94acsAct *aList;
  unsigned int aCnt;
  const struct bracha87Fig1 *inst0;   /* X's value broadcast, after a class 1 row */
  const unsigned char *cv0;
  unsigned char evValue8;             /* the BA value, as the seat takes it */
  unsigned char *evTag;               /* the arrival's tag, its proof behind its payload */
  const struct bracha87Fig1 *rowF;    /* the row's machine, 0 none yet */
  unsigned int rowBit;                /* its first bit in copyBudget */
  unsigned int rowSite;               /* where rowGate returns to */
  unsigned int evWin;                 /* WIN_*: where the arrival landed */
  unsigned int evNum;                 /* and the position it named there, 0 none */
  struct inst *evKept;                /* the kept assembly a part of it would go to */
  unsigned int rcvMade;               /* recover legs a row made, or memory refused */
  int evAuth;                         /* the event is this seat's own or its proof is done */
  unsigned int launchStep;            /* step 0, then the hand-back of its two messages */
  unsigned int ownSite;               /* where the own broadcast returns to */
  unsigned int askSite;               /* where the ask returns to: 0 not asked, 1 the kept
                                       * payload's, 2 the payload slot's */
  unsigned char *blob;                /* the arrival in hand: the dispatch leaves the
                                       * drain's block and comes back to free it */
  unsigned int blobLen;
  struct inst *I;                     /* the instance of the region now running */
  const unsigned char *rpub;
  unsigned int wi;
  const unsigned char *evName;      /* the row's name: the chain hash before its position */
  /* the key walk's: the position and seat asked for, where it returns
   * to, its cursor over the live window, and the key it derives */
  struct inst *kI;
  unsigned int kJ;
  unsigned int kSite;
  unsigned int kw;
  unsigned long ko;
  unsigned char kIkm[PSK_MASK_SIZE];
  unsigned char kNk[PSK_MASK_SIZE];
  unsigned char kInfo[AC_HASH_MAX + 1];
  unsigned int sx;
  /* the trees' cursors: a key, a node, a held row, a record, and the
   * bytes of a key a held row's shape starts */
  struct tnod kn;
  struct tnod *tn;
  struct ahead *ah;
  struct recIx *rx;
  struct inst *keptI;                 /* a position leaving the window, its kept assembly's */
  unsigned char *keptTab;
  unsigned char kb[AC_TAG_NAME - 1 + AC_HASH_MAX];
  /* the talk's and the unit arrival's, each left by goto keyWalk and
   * read on the way back in: a block's storage ends when it is left,
   * so theirs is the function's */
  const unsigned char *cv;
  const unsigned char *cj;          /* the INITIAL's v to rj */
  const struct bracha87Fig1 *inst;
  unsigned char ann;
  int heardOk;
  struct part pu;
  struct dist tmp;
  unsigned char apex[AC_HASH_MAX];
  struct dist *d;
  struct exch *e;
  unsigned int leaf;
  unsigned int rc;
  unsigned int og;
  int stray;
  unsigned int po;                  /* the part's signing offset, from its signature */
  unsigned int whichRoot;           /* the root its value matched, 2 where none was tried */
  int replay;                       /* a slot below the signer's high water, or at it under
                                     * another value, at or past the position that set it */
  int book;                         /* a second rotation of a context
                                     * whose successor is installed */
  int uDist;                        /* the unit's form: X's own to this
                                     * seat, else S's exchange unit */
  const unsigned char *heldApex;    /* the apex of the sign part held here */
  const unsigned char *pl;
  const unsigned char *sh;          /* the shard to gate, and its length */
  unsigned char *shOwn;             /* the shard where this seat owns it: the stash's */
  const unsigned char *sigp;        /* the signature, where the shape puts it */
  unsigned int shl;
  unsigned char **stash;
  unsigned int *stashLen;
  unsigned char *vf;
  const unsigned char *p;
  char fromS[16];                   /* " from S" on an exchange unit */
  unsigned int dWhy;                /* a description's refusal: 0 its bits past n, 1 its
                                     * length, 2 another subset, 3 a member's value */

  S = &V->p;
  I = 0;
  evName = 0;
  blob = 0;
  aList = 0;
  blobLen = 0;
  dg = 0;
  evPl = 0;
  evLen = 0;
  evCls = evKind = evX = evS = evFrom = evRound = evIdx = 0;
  dispatchSite = 0;
  g = 0;
  kI = 0;
  rx = 0;
  keptI = 0;
  keptTab = 0;
  if (nowUs - V->baseTickUs >= (unsigned long)BaseTickMs * 1000) {
    V->baseTickUs = nowUs;
    ++V->baseTicks;
  }
  rpN = 0;
  lMem = 0;
  V->aheadMore = 0;
  us = nowUs;
  switch (ev) {
  case EV_GO:    goto launch;
  case EV_INPUT: goto input;
  default:       goto pass;
  }


  /*
   * Launch the next instance: at the go, and then when the newest has
   * folded, every member of its subset has its verdict here, and a
   * message is left.  Its number counts this seat's launches; its name
   * is the link before it, and its keys are walked at use (keyWalk).
   * The live window grows to hold it; the oldest leaves at its end,
   * below.  Nothing of it is spent until its proposal is made: a launch
   * this seat's memory refuses waits outside the window, its number not
   * taken, and the seat's next call takes it again (launchMem).
   */
launch:
  V->launchDue = 1;
  if (V->nLive == V->liveCap) {
    struct inst **grown;

    if (!(grown = TESTALLOC(V, AC_MEM_LAUNCH, 0, realloc(V->live, (V->liveCap ? 2 * V->liveCap : 8) * sizeof (*grown)))))
      goto launchMem;
    V->live = grown;
    V->liveCap = V->liveCap ? 2 * V->liveCap : 8;
  }
  if ((I = V->launching))
    goto launchAgain;
  if (!(I = TESTALLOC(V, AC_MEM_LAUNCH, 1, calloc(1, sizeof (*I)))))
    goto launchMem;
  if (!(I->blob = TESTALLOC(V, AC_MEM_LAUNCH, 2, malloc(MsgMax)))
   || !(I->a = TESTALLOC(V, AC_MEM_LAUNCH, 3, calloc(1, bkr94acsSz(N - 1, CommitSz - 1, Rounds))))
   || !(I->oAcs = TESTALLOC(V, AC_MEM_LAUNCH, 4, calloc(N * N * (Rounds + 1), sizeof (*I->oAcs) + 1)))
   || !(I->rAcs = TESTALLOC(V, AC_MEM_LAUNCH, 5, calloc(N * RACS_ROW + N * N * (Rounds + 1), 1)))
   || !(I->tab = TESTALLOC(V, AC_MEM_LAUNCH, 6, calloc(1, INST_TAB_SZ)))
   || !(I->rowUs = TESTALLOC(V, AC_MEM_LAUNCH, 9, calloc(1, (2 * N * N + Rounds + 1) * sizeof (*I->rowUs)
                                                           + BITS(N * N * (Rounds + 1)))))) {
    free(I->blob);
    free(I->a);
    free(I->oAcs);
    free(I->rAcs);
    free(I->tab);
    free(I->rowUs);
    free(I);
    goto launchMem;
  }
  instCarve(S, I, I->tab);
  I->num = V->launched + 1;
  /* nothing of this seat's to propose: another seat's rows for the
   * position launched it, and its input is what the caller gives when
   * asked, its noop, or the rotation or switch its context is due */
  if (I->num > 1 && !V->pend && !V->avail && !V->ended)
    ++V->c.launchOnRows;
  V->aheadNew = 0;
  V->avail = 0;
  V->launching = I;
launchAgain:

  /*
   * The proposal, one an instance.  A rotation that was not agreed --
   * this seat was left out of the subset -- is presented again, the
   * same value under the same signature.  Else, the signing context
   * spent, its payload slots all signed, the seat SWITCHES to the
   * successor its agreed rotation installed at every seat.  Else, the
   * signing context's rotation not yet made, the ROTATION: a successor
   * context is generated and the hash of this context's key and the
   * successor's is the value, signed at slot 0.  Else the caller is
   * asked (propose): the same bytes as the payload a subset left out,
   * that payload presented again, else its message, a payload, at the
   * next slot, or, with none, the NOOP there.
   */
  if (V->pend) {
    I->own = V->pend;
    ++I->own->ref;
    I->again = 1;
    trace(V, I->num, "the rotation left out is presented again");
    goto proposed;
  }
  /* a payload a subset left out, kept: the caller is asked first, ahead
   * of the switch, since it is signed under the context in hand, and
   * the same bytes, by their hash, present it again, the same value
   * under the same signature, no slot spent; anything else lets it go,
   * its slot spent, and what the caller gave goes on below */
  askSite = 0;
  if (V->cache) {
    askSite = 1;
    goto ask;
askedKept:
    if (I->blobLen) {
      unsigned char oh[AC_HASH_MAX];

      if (TESTCALL(V, AC_MEM_LAUNCH, 8, -1, hashBuf(S, I->blob, I->blobLen, oh)))
        goto launchMem;
      if (!memcmp(oh, V->cache->origHash, CommitSz)) {
        I->own = V->cache;
        ++I->own->ref;
        I->again = 1;
        ++V->c.again;
        trace(V, I->num, "the payload left out is presented again, the caller's same bytes (slot %u)", I->own->off);
        goto proposed;
      }
    }
    ownDrop(S, V->cache);
    V->cache = 0;
  }
  if (!(I->own = TESTALLOC(V, AC_MEM_LAUNCH, 7, calloc(1, OWN_SZ))))
    goto launchMem;
  I->own->ref = 1;
  if (V->rotated && V->slot >> MlsS) {
    wipe(V->mls.r, mlsPrSz(&V->mls));
    free(V->mls.r);
    V->mls = V->mlsNext;
    V->mlsNext.r = 0;
    memcpy(V->cur, PUBNEXT(V, V->self), SignSz);
    ++V->gen;
    V->slot = SLOT_PAY;
    V->rotated = 0;
    I->switched = 1;
    trace(V, I->num, "switched to the successor %02x%02x..",
          PUBNEXT(V, V->self)[0], PUBNEXT(V, V->self)[1]);
  }
  /* the successor is made, and the rotation's value signed, before the
   * seat holds it as made: a launch this seat's memory refuses here
   * makes it anew */
  if (!V->rotated) {
    unsigned char *wa;

    if (!(V->mlsNext.r = TESTALLOC(V, AC_MEM_ROT, 0, malloc(mlsPrSz(&V->mlsNext))))
     || !(wa = TESTALLOC(V, AC_MEM_ROT, 1, malloc(mlsWaSz(&V->mlsNext)))))
      goto rotMem;
    V->cb->random(V->cb->ctx, V->mlsNext.r, mlsPrSz(&V->mlsNext));
    if (!(rpub = TESTCALL(V, AC_MEM_ROT, 3, 0, mlsHash(&V->mlsNext, wa)))) {
      wipe(wa, mlsWaSz(&V->mlsNext));
      free(wa);
      goto rotMem;
    }
    memcpy(I->own->succ, rpub, SignSz);
    wipe(wa, mlsWaSz(&V->mlsNext));
    free(wa);
    I->own->end = V->ended != 0;
    if (TESTCALL(V, AC_MEM_ROT, 4, -1, apexBuf(S, V->cur, 0, I->own->succ, SignSz, EndMark, I->own->end, 0, 0, I->own->apex)))
      goto rotMem;
    if (AC_FAULT_SLOT0(TESTFAULT(V)) && !V->gen) {
      /* -f 7, -f 15: the successor made and never proposed; slot 0 is
       * spent below, on the payload's apex */
      V->rotated = 1;
      trace(V, I->num, "the successor made, slot 0 kept for the payload's apex");
    } else {
      if (!(I->own->sig = TESTALLOC(V, AC_MEM_ROT, 2, malloc(SigLen)))
       || !TESTCALL(V, AC_MEM_ROT, 5, 0, mlsSign(&V->mls, SIGN_DG(I->own->apex, sDg), I->own->sig, 0)))
        goto rotMem;
      V->rotated = 1;
      I->own->kind = AC_ROTATION;
      I->own->underNext = I->switched;
      if (I->blobLen) {                 /* the caller's answer, the rotation in its place */
        wipe(I->blob, I->blobLen);
        I->blobLen = 0;
      }
      trace(V, I->num, "rotation%s: the successor %02x%02x.., the value %02x%02x.. signed at slot 0",
            I->own->end ? ", carrying the end" : "", I->own->succ[0], I->own->succ[1], I->own->apex[0], I->own->apex[1]);
      goto proposed;
    }
  }
#ifdef AC_TEST
  /* -f 16: in the first payload's place, a second rotation of the first
   * context, slot 0 signed again over another successor than the one
   * the book installed at every seat, presented once; -f 17: over the
   * same one, the rotation the seats folded presented again */
  if ((TESTFAULT(V) == AC_FAULT_BOOK || TESTFAULT(V) == AC_FAULT_AGAIN) && !V->gen && V->slot == SLOT_PAY
   && !V->test->dealt) {
    memcpy(I->own->succ, PUBNEXT(V, V->self), SignSz);
    if (TESTFAULT(V) == AC_FAULT_BOOK)
      I->own->succ[0] ^= 0x01;
    I->own->end = V->ended != 0;
    /* a fault's memory is never refused (-O m refuses -f), and slot 0
     * is in range */
    if (apexBuf(S, V->cur, 0, I->own->succ, SignSz, EndMark, I->own->end, 0, 0, I->own->apex)
     || !(I->own->sig = malloc(SigLen))
     || !mlsSign(&V->mls, SIGN_DG(I->own->apex, sDg), I->own->sig, 0))
      TESTASSERT(0);
    I->own->kind = AC_ROTATION;
    I->own->underNext = I->switched;
    ++V->test->dealt;
    V->test->dealtAt = I->num;
    trace(V, I->num, "a second rotation of the first context: the successor %02x%02x.., the value %02x%02x.. signed at slot 0",
          I->own->succ[0], I->own->succ[1], I->own->apex[0], I->own->apex[1]);
    goto proposed;
  }
#endif
  if (!askSite) {
    askSite = 2;
    goto ask;
  }
askedSlot:
  /* the caller's end called since it gave a message -- inside propose,
   * or a launch its memory refused taken again -- and its message is
   * let go: nothing this seat signs from the call is unmarked */
  if (V->ended && I->blobLen) {
    wipe(I->blob, I->blobLen);
    I->blobLen = 0;
  }
#ifdef AC_TEST
  if (AC_FAULT_SPENT(TESTFAULT(V)) && !V->gen && !V->test->dealt
   && V->slot == SLOT_PAY + (TESTFAULT(V) == AC_FAULT_REUSE ? 1 : 2)) {
    I->own->off = SLOT_PAY;
    ++V->test->dealt;
    V->test->dealtAt = I->num;
    trace(V, I->num, "%s: the payload signed at slot %u again", TESTFAULT(V) == AC_FAULT_REUSE ? "reuse" : "below", SLOT_PAY);
  } else
#endif
  I->own->off = V->slot;
#ifdef AC_TEST
  /* -f 18: the first payload dispersed with its message let go */
  if (TESTFAULT(V) == AC_FAULT_EMPTY && I->blobLen && !V->test->dealt) {
    wipe(I->blob, I->blobLen);
    I->blobLen = 0;
    ++V->test->dealt;
    V->test->dealtAt = I->num;
    trace(V, I->num, "empty: a payload of the empty message dispersed");
    goto emptyDealt;
  }
#endif
  if (!I->blobLen) {
    I->own->kind = AC_NOOP;
    I->own->end = V->ended != 0;
    if (TESTCALL(V, AC_MEM_SIGN, 2, -1, apexBuf(S, V->cur, I->own->off, EndMark, I->own->end, 0, 0, 0, 0, I->own->apex))
     || !(I->own->sig = TESTALLOC(V, AC_MEM_SIGN, 0, malloc(SigLen)))
     || !TESTCALL(V, AC_MEM_SIGN, 1, 0, mlsSign(&V->mls, SIGN_DG(I->own->apex, sDg), I->own->sig, I->own->off)))
      goto launchMem;
    /* the slot spent, its signature made */
    if (I->own->off == V->slot)
      ++V->slot;
    trace(V, I->num, "noop%s: the hash of the key and slot%s signed at slot %u",
          I->own->end ? ", carrying the end" : "", I->own->end ? " and the end's byte" : "", I->own->off);
    goto proposed;
  }
#ifdef AC_TEST
emptyDealt:
#endif

  /*
   * Distribute.  The blob is hashed, huffman compressed and encrypted
   * under a fresh K by the keystream nonced on orig_hash; the
   * ciphertext is RS-sharded (k = T, m = R - T) under an rsecMk tree; K
   * is Shamir-split at R points the hidden seed derives, under an sssMk
   * tree whose leaves bind the seed; the apex commits the hash and both
   * roots and is MLS-signed once at the payload slot.  The clear
   * leaves, proofs and shards are kept; unitPut masks per send.  Seat
   * N-1 under -f commits its fraud before the tree is built over it, so
   * every unit still verifies where the construction says it does.
   */
  {
    struct own *o;
    unsigned char seed[SEED_LEN];
    unsigned char pts[256];
    unsigned char ip[AC_SEATS];
    unsigned char *ivp[AC_SEATS];
    unsigned char *sharePtr[AC_SEATS];
    const unsigned char *leafPtr[AC_SEATS];
    const unsigned char *dptr[AC_SEATS];
    unsigned char *pptr[AC_SEATS];
    const unsigned char *shardPtr[AC_SEATS];
    unsigned char *comp;
    unsigned char *ivBuf;
    unsigned char *shareBuf;
    unsigned char *sssw;
    unsigned char *rsecw;
    const unsigned char *p;
    unsigned int cap;
    unsigned int clen;
    unsigned int rr;
    unsigned int kk;
    unsigned int m;
    int fault;
    int failed;

    o = I->own;
    fault = TESTFAULT(V);
    rr = N - 1;
    kk = Threshold;
    m = rr - kk;
#ifdef AC_TEST
  distAgain:                            /* -f 13's second value */
#endif
    failed = 0;
    comp = ivBuf = shareBuf = sssw = rsecw = 0;
    V->cb->random(V->cb->ctx, seed, SEED_LEN);
    geometry(S, seed, N, pts);
    if (TESTCALL(V, AC_MEM_DIST, 12, -1, hashBuf(S, I->blob, I->blobLen, o->origHash)))
      goto distFail;
    cap = I->blobLen + 1024;
#ifdef AC_TEST
    if (V->test && V->test->hufShort)
      cap = 1;                          /* -O h:k: the stream past its first room */
#endif
    if (!(comp = TESTALLOC(V, AC_MEM_DIST, 0, malloc(cap))))
      goto distFail;
    /* hufEncode is never 0 (huf.h) */
    clen = hufEncode(comp, cap, I->blob, I->blobLen);
    TESTASSERT(clen);
    if (clen > cap) {
      wipe(comp, cap);                  /* the stream's first cap bytes */
      free(comp);
      cap = clen;
      if (!(comp = TESTALLOC(V, AC_MEM_DIST, 1, malloc(cap))))
        goto distFail;
      clen = hufEncode(comp, cap, I->blob, I->blobLen);
      TESTASSERT(clen);
    }
    /* dealt randomness: K, then the t pad values Shamir needs */
    if (!(ivBuf = TESTALLOC(V, AC_MEM_DIST, 2, malloc(kk * KEY_LEN))))
      goto distFail;
    V->cb->random(V->cb->ctx, ivBuf, kk * KEY_LEN);
    ip[0] = pts[0];
    for (j = 1; j < kk; ) {
      unsigned char q;
      unsigned int e;

      V->cb->random(V->cb->ctx, &q, 1);
      for (e = 0; e < j && ip[e] != q; ++e)
        ;
      if (e == j)
        ip[j++] = q;
      wipe(&q, sizeof (q));
    }
    for (j = 0; j < kk; ++j)
      ivp[j] = ivBuf + j * KEY_LEN;
    if (!(shareBuf = TESTALLOC(V, AC_MEM_DIST, 3, malloc(rr * KEY_LEN))))
      goto distFail;
    for (i = 0; i < rr; ++i)
      sharePtr[i] = shareBuf + i * KEY_LEN;
    sss(ip, pts + 1, ivp, sharePtr, kk, rr, KEY_LEN);
    for (i = 0; i < rr; ++i) {
      memcpy(OWN_LEAF(o, i), seed, SEED_LEN);
      memcpy(OWN_LEAF(o, i) + SEED_LEN, sharePtr[i], KEY_LEN);
      leafPtr[i] = OWN_LEAF(o, i);
    }
    /* -f 2: a share off the polynomial, committed the same way; -f 5
     * every share but the last T, so the good subset comes last, each
     * in its own byte: flips in one byte cancel at K where two leaves'
     * coefficients at the secret's point are equal, one subset in 256,
     * and that subset reproduces the hash */
    if (fault == AC_FAULT_SHARE)
      OWN_LEAF(o, 0)[SEED_LEN] ^= 0x01;
    /* -f 9: a share of leaf 1 and a shard of leaf 0 (below), so that a
     * seat holding T good shares beside the bad one may hold no good T
     * shards yet, the case the end's relaxed pass must cover */
    if (fault == AC_FAULT_BOTH)
      OWN_LEAF(o, 1)[SEED_LEN] ^= 0x01;
    if (fault == AC_FAULT_SALT)
      for (i = 0; i < (rr > kk ? rr - kk : 1); ++i)
        OWN_LEAF(o, i)[SEED_LEN + i % KEY_LEN] ^= 0x01;
    /* -f 3: the tree committed under a geometry the seed does not
     * derive: leaves 0 and 1 bound to each other's points */
    if (fault == AC_FAULT_GEOM) {
      unsigned char x;

      x = pts[1];
      pts[1] = pts[2];
      pts[2] = x;
      wipe(&x, sizeof (x));
    }
    if (!(sssw = TESTALLOC(V, AC_MEM_DIST, 4, malloc(sssMkWaSz(CommitH, rr))))
     || !(p = TESTCALL(V, AC_MEM_DIST, 13, 0, sssMkHash(&SssPlug, pts[0], pts + 1, leafPtr, MVAL_LEN, rr, sssw))))
      goto distFail;
    memcpy(o->sssRoot, p, CommitSz);
    for (i = 0; i < rr; ++i)
      if (!TESTCALL(V, AC_MEM_DIST, 14, 0, sssMkProof(&SssPlug, rr, i, sssw, OWN_SSSPF(o, i))))
        goto distFail;
    o->shardLen = (clen + kk - 1) / kk;
    if (fault == AC_FAULT_PAD)             /* -f 6: at least one padding byte */
      o->shardLen = clen / kk + 1;
    if (o->shardLen > ShardMax
     || !(o->shards = TESTALLOC(V, AC_MEM_DIST, 5, malloc(rr * o->shardLen))))
      goto distFail;
    memcpy(o->shards, comp, clen);
    memset(o->shards + clen, 0, kk * o->shardLen - clen);
    /* the keystream over the whole padded ciphertext, the thing
     * dispersed: an assembler's XOR over the same length then reads the
     * padding back as zero, which the empty message's test needs */
    keystream(S, ivBuf, o->origHash, o->shards, kk * o->shardLen);
    /* -f 4: a consistent codeword of the wrong bytes.  Both codes are
     * built over the flipped ciphertext, so every part verifies and
     * re-encodes consistent, and no T-subset reproduces the signed
     * hash. */
    if (fault == AC_FAULT_CT)
      o->shards[0] ^= 0x01;
    for (j = 0; j < kk; ++j)
      dptr[j] = o->shards + j * o->shardLen;
    for (j = 0; j < m; ++j)
      pptr[j] = o->shards + (kk + j) * o->shardLen;
    if (rsecEncode(dptr, pptr, o->shardLen, kk, m))
      goto distFail;
    for (i = 0; i < rr; ++i)
      shardPtr[i] = o->shards + i * o->shardLen;
    /* -f 1: a non-codeword.  The tree is built over the flipped shard,
     * so its proof verifies everywhere and only the re-encode at
     * threshold can tell. */
    if (fault == AC_FAULT_SHARD || fault == AC_FAULT_BOTH)
      o->shards[0] ^= 0x01;
    /* -f 6: the last byte of data shard k-1, padding, flipped after the
     * parity and before the tree: every subset reproduces the message */
    if (fault == AC_FAULT_PAD)
      o->shards[kk * o->shardLen - 1] ^= 0x01;
    if (!(rsecw = TESTALLOC(V, AC_MEM_DIST, 6, malloc(rsecMkWaSz(CommitH, rr)))))
      goto distFail;
    if (!(p = TESTCALL(V, AC_MEM_DIST, 15, 0, rsecMkHash(&RsecPlug, shardPtr, o->shardLen, rr, rsecw))))
      goto distFail;
    memcpy(o->rsecRoot, p, CommitSz);
    for (i = 0; i < rr; ++i)
      if (!TESTCALL(V, AC_MEM_DIST, 16, 0, rsecMkProof(&RsecPlug, rr, i, rsecw, OWN_RSECPF(o, i))))
        goto distFail;
    if (TESTCALL(V, AC_MEM_DIST, 17, -1, apexBuf(S, V->cur, o->off, o->origHash, CommitSz, o->rsecRoot, CommitSz, o->sssRoot, CommitSz,
                o->apex))
     || !(o->sig = TESTALLOC(V, AC_MEM_DIST, 7, malloc(SigLen)))
     || !TESTCALL(V, AC_MEM_DIST, 18, 0, mlsSign(&V->mls, SIGN_DG(o->apex, sDg), o->sig, o->off)))
      goto distFail;
    /* the faults below: their memory is never refused (-O m refuses
     * -f), and their slots are in range */
    /* -f 7: the apex signed again at slot 0, the rotation's, for seat 0
     * (unitPut deals it there in a rotation's shape) */
    if (fault == AC_FAULT_TWOFACE && !V->gen && o->off == SLOT_PAY
     && (!(o->sig0 = malloc(SigLen)) || !mlsSign(&V->mls, SIGN_DG(o->apex, sDg), o->sig0, 0)))
      TESTASSERT(0);
    /* -f 15: the apex signed again at slot 0, for seat 0 (unitPut deals
     * it there in the payload's shape) */
    if (fault == AC_FAULT_SLOTZERO && !V->gen && o->off == SLOT_PAY
     && (!(o->sig1 = malloc(SigLen)) || !mlsSign(&V->mls, SIGN_DG(o->apex, sDg), o->sig1, 0)))
      TESTASSERT(0);
    /* -f 8: the apex, hashed under the current key, signed again by the
     * installed successor at its first payload slot, for seat 0
     * (unitPut deals it there in the payload's shape) */
    if (fault == AC_FAULT_SPLIT && !V->gen && V->mlsNext.r && o->off == SLOT_PAY + 1
     && (!(o->sig1 = malloc(SigLen)) || !mlsSign(&V->mlsNext, SIGN_DG(o->apex, sDg), o->sig1, SLOT_PAY)))
      TESTASSERT(0);
    /* -f 14: the same header hashed under the installed successor's key
     * at the same slot, and that value signed by the successor there,
     * for seat 0 (unitPut masks its leaf under that value): under the
     * current key the header is the value agreed and the signature
     * extracts to the successor, under the successor it is another */
    if (fault == AC_FAULT_TWOKEY && !V->gen && V->mlsNext.r && (V->hasNext[V->self] & 1) && o->off == SLOT_PAY + 1
     && (!(o->sig1 = malloc(SigLen))
      || !(o->apex1 = malloc(CommitSz))
      || apexBuf(S, PUBNEXT(V, V->self), o->off, o->origHash, CommitSz, o->rsecRoot, CommitSz, o->sssRoot, CommitSz, o->apex1)
      || !mlsSign(&V->mlsNext, SIGN_DG(o->apex1, sDg), o->sig1, o->off)))
      TESTASSERT(0);
    /* the same apex signed again at the next slot, spent here so this
     * seat never signs another value there */
    if (fault == AC_FAULT_TWOSLOT && !V->gen && o->off == SLOT_PAY
     && (!(o->sig1 = malloc(SigLen)) || !mlsSign(&V->mls, SIGN_DG(o->apex, sDg), o->sig1, o->off + 1)))
      TESTASSERT(0);
#ifdef AC_TEST
    if (o->sig0 || o->sig1) {
      ++V->test->dealt;
      V->test->dealtAt = I->num;
    }
#endif
    trace(V, I->num, "distributed apex %02x%02x.. at slot %u, unit %u bytes%s",
          o->apex[0], o->apex[1], o->off, UnitFixed + o->shardLen,
          fault == AC_FAULT_SHARD ? " (a shard flipped)" : fault == AC_FAULT_SHARE ? " (a share flipped)"
          : fault == AC_FAULT_GEOM ? " (points 0 and 1 swapped)"
          : fault == AC_FAULT_CT ? " (a ciphertext byte flipped)"
          : fault == AC_FAULT_SALT ? " (every share but the last T flipped)"
          : fault == AC_FAULT_PAD ? " (a padding byte flipped)"
          : fault == AC_FAULT_BOTH ? " (a shard and a share flipped, two leaves)"
          : o->sig0 ? " (the apex signed at slot 0 too, to seat 0 in a rotation's shape)"
          : o->sig1 && fault == AC_FAULT_TWOSLOT ? " (the apex signed at the next slot too, to seat 0)"
          : o->sig1 && fault == AC_FAULT_SLOTZERO ? " (the apex signed at slot 0 too, to seat 0 in the payload's shape)"
          : o->apex1 ? " (the header signed by the successor too, at its slot, over its value: to seat 0)"
          : o->sig1 ? " (the apex signed under the successor too, to seat 0)"
          : o != I->own ? " (a second value, the blob's first byte flipped: its INITIAL to seats 0..t-1, its sign part to seat t)"
          : "");
    goto distFree;

  distFail:
    failed = 1;

  distFree:
    /* the dealt randomness, the shares, the plaintext and the shares'
     * work area are wiped whichever way this was reached */
    wipe(seed, sizeof (seed));
    wipe(pts, sizeof (pts));       /* the dealt geometry */
    wipe(ip, sizeof (ip));         /* its point and the pads' */
    if (comp)
      wipe(comp, cap);
    if (ivBuf)
      wipe(ivBuf, kk * KEY_LEN);
    if (shareBuf)
      wipe(shareBuf, rr * KEY_LEN);
    if (sssw)
      wipe(sssw, sssMkWaSz(CommitH, rr));
    free(comp);
    free(ivBuf);
    free(shareBuf);
    free(sssw);
    free(rsecw);
#ifdef AC_TEST
    /* -f 13: a second value for the position, the blob with its first
     * byte flipped, distributed the same way and signed at the next
     * slot, or at the same slot under -f 13:o; the egress deals it */
    if (!failed && fault == AC_FAULT_POOLS && o == I->own && !V->gen && o->off == SLOT_PAY && I->blobLen) {
      if (!(o->alt = calloc(1, OWN_SZ)))
        TESTASSERT(0);                  /* -O m refuses -f */
      o->alt->ref = 1;
      o->alt->off = o->off + !V->test->poolSame;
      o->alt->underNext = o->underNext;
      I->blob[0] ^= 0x01;
      o = o->alt;
      goto distAgain;
    }
    if (o != I->own) {
      I->blob[0] ^= 0x01;
      o = I->own;
      if (!failed) {
        ++V->test->dealt;
        V->test->dealtAt = I->num;
      }
    }
#endif
    if (failed)
      goto launchMem;
    /* the slot spent, its signature made, and the next under the
     * two-slot fault, spent on the same apex, or on -f 13's second value
     * where it is not at this slot */
    if (o->off == V->slot)
      V->slot += 1 + ((fault == AC_FAULT_TWOSLOT && o->sig1) || (o->alt && o->alt->off != o->off));
  }
  goto proposed;

  /*
   * A launch this seat's memory refused: nothing of it is spent -- no
   * number, no slot, no successor made; a switch to the successor
   * already installed stands, as the launch would have made it -- and
   * what it made is let go; the caller was asked
   * at most once, and its message stays with the waiting instance.  The
   * seat's next call takes it again; the rest of this one goes on
   * without it.
   */
rotMem:
  if (V->mlsNext.r) {
    wipe(V->mlsNext.r, mlsPrSz(&V->mlsNext));
    free(V->mlsNext.r);
    V->mlsNext.r = 0;
  }
launchMem:
  ++V->c.ownMem;
  if ((I = V->launching) && I->own) {
    ownDrop(S, I->own);
    I->own = 0;
  }
  lMem = 1;
  goto work;

  /* the ask: the caller's message, asked once a launch, into the blob:
   * refused, as at the caller's word of none, where its huffman stream
   * would not fit the ciphertext bound, T of the wire's longest data
   * parts.
   * The encoder in the tree writes its input raw behind a length and a
   * flag whenever coding would not make it shorter, and MsgMax is the
   * longest whose raw form fills the room (derive), so a message within
   * it always fits: only a length past MsgMax, the caller's error, is
   * refused.  huf.h states no such bound, so the stream is
   * made once here to know, and again at distribute, the same bytes,
   * and no message asked fails there.  None, at the payload slot: the
   * NOOP, which spends a slot all the same, so the context's clock
   * keeps its instance cadence */
ask:
  /* past the caller's end nothing is asked: what it gives is a noop,
   * and a payload a subset left out goes */
  if (!I->asked && !V->ended) {
    I->asked = 1;
    if ((I->blobLen = V->cb->propose(V->cb->ctx, I->blob, MsgMax))) {
      unsigned int room;

      if (I->blobLen > MsgMax)
        goto tooLong;
      room = ShardMax * Threshold;
#ifdef AC_TEST
      /* -O h:k: the k-th proposal's stream given no room */
      if (V->test && V->test->hufShort && ++V->test->hufAsked == V->test->hufShort)
        room = 1;
#endif
      j = hufEncode(V->pbuf, room, I->blob, I->blobLen);
      TESTASSERT(j);                    /* never 0 (huf.h) */
      /* the stream is had for its length alone: wiped as far as written */
      wipe(V->pbuf, j < room ? j : room);
      if (j > room) {
      tooLong:
        ++V->c.proposeLong;
        wipe(I->blob, MsgMax);
        I->blobLen = 0;
      }
    }
  }
  if (askSite == 1)
    goto askedKept;
  goto askedSlot;

  /* the proposal made, the launch is spent: its number and its place in
   * the live window.  A pass in hand past the live instances, at a
   * record's machines: the launch moves every record's place up one,
   * and the pass stays on the record it is at, whose legs it is
   * sweeping */
proposed:
  V->launching = 0;
  V->launchDue = 0;
  ++V->launched;
  if (V->swPhase != SW_IDLE && V->sIx >= V->nLive)
    ++V->sIx;
  V->live[V->nLive++] = I;
  if (V->nLive > V->c.liveMost)
    V->c.liveMost = V->nLive;
  if (!V->aheadDue)
    V->aheadAt = V->launched;
  V->aheadDue = 1;
  I->launchTick = V->ticks;
  I->launchUs = I->sweptUs = us;
  V->sweepOld = 1;
  memcpy(I->prev, V->chain, CommitSz);
  I->byName.k0 = I->prev[0];
  I->byName.key = I->prev + 1;
  I->byName.seq = 0;
  I->byName.own = I;
  tIns(&V->liveName, &I->byName);
  for (i = 0; i < N; ++i) {
    memcpy(ROOT(I, i), PUB(V, i), SignSz);
    memcpy(ROOTNEXT(I, i), PUBNEXT(V, i), SignSz);
  }
  memcpy(I->hasNext, V->hasNext, N);
  memcpy(I->gen, V->promoted, N * sizeof (*I->gen));
  trace(V, I->num, "launched");
  /* this seat holds its own proposal's header by construction, and is
   * the one presenting a rotation until it is agreed */
  if (I->own->kind == AC_ROTATION && V->pend != I->own && !TESTBOOK(V, I)) {
    V->pend = I->own;
    ++I->own->ref;
  }
  memcpy(I->dist[V->self].apex, I->own->apex, CommitSz);
  memcpy(I->dist[V->self].origHash, I->own->origHash, CommitSz);
  memcpy(I->dist[V->self].sssRoot, I->own->sssRoot, CommitSz);
  memcpy(I->dist[V->self].rsecRoot, I->own->rsecRoot, CommitSz);
  I->dist[V->self].shardLen = I->own->shardLen;
  I->dist[V->self].off = I->own->off;
  I->dist[V->self].underNext = I->own->underNext;
  I->dist[V->self].kind = I->own->kind;
  I->dist[V->self].end = I->own->end;
  I->dist[V->self].sign = I->dist[V->self].held = 1;
  I->verdict[V->self] = AC_PASS;

  /*
   * The ACS seat, on the seat's clock until the deployment's abandon,
   * its count of sweeps, or the library's round ceiling short of it,
   * its state held until then, since a seat that forgot it could
   * neither finish the agreement nor, by Lemma 1, run it again.  It
   * re-sends what it owes to the seats not recorded as having it, and
   * its own value broadcast among that is its presence to them.
   * Step 0 of this seat's value broadcast -- (initial, hash) and the
   * unit beside it owed to every other seat, both fed straight back to
   * self -- once no pass is in hand, unless -z holds it: the laggard's
   * new proposal leaves late, too late for this instance's subset; one
   * presented again leaves with no pass in hand.
   */
  /* no abandon count: the agreement runs until its subset is had, its
   * own or DISCOVERed, and this seat lets it go after that (below), as
   * the ABAP README has a caller that gives no count do.  Before the
   * subset nothing is forgotten, so nothing is said twice under a tag */
  memset(I->a, 0, bkr94acsSz(N - 1, CommitSz - 1, Rounds));
  pr = bkr94acsInit(I->a, N - 1, MaxByz, CommitSz - 1, V->self, Rounds, RowPatience, Patience * INIT_SWEEPS, 0,
                    coinFn, V, 1);
  TESTASSERT(!pr);                      /* its refusals are parameters derive validated */
  memset(I->oAcs, 0, N * N * (Rounds + 1) * (sizeof (*I->oAcs) + 1));
  I->saidG = (unsigned char *)(I->oAcs + N * N * (Rounds + 1));
  I->sweepGen = 1;
  I->rowCyc = I->rowUs + 2 * N * N;
  I->aQ = (unsigned char *)(I->rowCyc + Rounds + 1);
  memset(I->aQ, 0, BITS(N * N * (Rounds + 1)));
  I->aQn = 0;
  I->aQd = 0;
  I->aQe = 0;
  I->aQUs = 0;
  if (UnitFixed + I->own->shardLen > V->c.unitMax)
    V->c.unitMax = UnitFixed + I->own->shardLen;
#ifdef AC_TEST
  if (V->test && V->test->lag && !I->again) {
    I->lagUntil = V->ticks + V->test->lag;
    goto work;
  }
#endif
  I->ownDue = V->ownDue = 1;
  goto work;

  /*
   * This seat's value broadcast: step 0, then the hand-back of its
   * (initial, v) and its unit to itself.  Entered from the talk with no
   * pass in hand, or when -z releases it.
   */
ownBroadcast:
  TESTASSERT(!I->acsAbandoned || I->ceiling);  /* the let-go clears ownDue and lagUntil */
  I->dist[V->self].fedBeside = 1;
  I->launched = 1;
  launchStep = 0;
  nacts = bkr94acsBroadcast(I->a, I->own->apex, V->acts);
  acsSite = SITE_LAUNCH;
  aqBa = N;
ownLaunch:
  aList = V->acts;
  aCnt = nacts;
  goto runAcs;
runAcsLaunchDone:
  if (launchStep == 0) {
    ++launchStep;
    nacts = bkr94acsInput(I->a, BRACHA87_INITIAL, V->self, V->self, 0, V->self, I->own->apex, 0, V->acts);
    aqBa = aqQ = V->self;
    aqK = 0;
    goto ownLaunch;
  }
  if (launchStep == 1) {
    ++launchStep;
    nacts = bkr94acsInput(I->a, BRACHA87_BESIDE, V->self, V->self, 0, V->self, 0, 0, V->acts);
    aqBa = aqQ = V->self;
    aqK = 0;
    goto ownLaunch;
  }
  switch (ownSite) {
  case 0:  goto ownBroadcastTalkDone;
  default: goto ownBroadcastLagDone;
  }
  /*
   * The pass, EV_WORK: what the egress framer has due goes to the
   * caller's send, until the caller refuses one, which then stays due
   * and the caller, who refused it, knows to wait for its socket; the
   * held message to the framer, which a full table keeps held; the
   * tick, when due and no pass is in hand, starts a sweep pass, and
   * between ticks an agreement due its sweep starts a pass of the
   * agreements alone; then the work.  The caller calls at least every
   * tick.
   */
pass:
  while ((dgl = rsecFrmEgrGet(&V->egr, us, &dg))) {
    if (!V->cb->send(V->cb->ctx, dg[1], dg + 1 + dg[0], dgl - 1 - dg[0])) {
      ++V->c.sendRefused;
      break;
    }
    rsecFrmEgrSent(&V->egr, us);
    ++V->c.dgSent;
    V->c.dgBytes += IPUDP_HDR + dgl - 1 - dg[0];
  }
  if (V->held) {
    putSite = 0;
    goto heldPut;
  }
heldPutPassDone:
  if (V->quiet)
    return;
  if (V->swPhase == SW_IDLE && us - V->lastTickUs >= (unsigned long)TickMs * 1000
#ifdef AC_TEST
   && !(V->test && V->test->tickHeld)
#endif
  ) {
#ifdef AC_TEST
    /* an empty framer holds no message of any position: a count stuck
     * past it would hold that unit from every sweep to come */
    {
      unsigned long at;
      unsigned int u;

      if (V->test && !V->held && !rsecFrmEgrDue(&V->egr, &at)) {
        for (i = 0; i < V->nLive + V->nKept; ++i) {
          if (i >= V->nLive && V->kept[i - V->nLive]->gone)
            continue;                   /* its name let go: no leaving finds it */
          for (u = 0; u < 2 * N * N; ++u)
            TESTASSERT(!(i < V->nLive ? V->live[i] : V->kept[i - V->nLive])->unitIn[u]);
        }
        ++V->test->drained;
      }
    }
#endif
    if (us - V->lastTickUs - (unsigned long)TickMs * 1000 > V->c.overUs)
      V->c.overUs = us - V->lastTickUs - (unsigned long)TickMs * 1000;
    V->lastTickUs = V->passUs = us;
    /* the count's 0 is "none" to the ticks it stamps (lateAt), so its
     * wrap passes over it, as the legs' does (lastGone), stepped a leg
     * tick past its last as a leg's sweep is due */
    if (!++V->ticks)
      V->ticks = 1;
    V->letGo = 1;
    if (us - V->legTickUs >= (unsigned long)LegTickMs * 1000) {
      V->legTickUs = us;
      if (!++V->legTicks)
        V->legTicks = 1;
    }
    /* the framer's reckoning, once past, is now: a clock that runs on
     * past half its range while nothing is put would read it ahead */
    if (V->egrEndUs - us > ~0UL / 2)
      V->egrEndUs = us;
    /* the tick's load, each link's and the ingress's */
    for (i = 0; i < N; ++i) {
      if (i == V->self)
        continue;
      if (V->tickNow[2 * i] > SEATC(V, i).sentTickMost)
        SEATC(V, i).sentTickMost = V->tickNow[2 * i];
      if (V->tickNow[2 * i + 1] > SEATC(V, i).recvTickMost)
        SEATC(V, i).recvTickMost = V->tickNow[2 * i + 1];
      V->tickNow[2 * i] = V->tickNow[2 * i + 1] = 0;
    }
    if (V->recvNow > V->c.recvTickMost)
      V->c.recvTickMost = V->recvNow;
    V->recvNow = 0;
    /* nothing live here: what this seat said of its newest position has
     * reached its counts, and a seat whose proven rows stop short of that
     * position has not said it was there.  It is owed the word still, as a
     * re-send is, retired by its own alone: the newest record's
     * description, to it alone, once the position has left and at every
     * abandon after, and, the last link gone, at every tick, since the
     * abandon that is left is all the saying there will be: until it names
     * the position or the end is run.  It cannot place the name, or minted
     * it last, and launches its next position on it, whose rows name a
     * record.  Where every seat has been
     * heard to name the newest position nothing is said.  It is no answer
     * to a row, so it leaves the one a tick of those (DESC_AT) as it was: a
     * record's own description, asked for, takes its place */
    if (!V->nLive && V->recNew && !END_SHUT(V)
     && (!V->behindAt || V->lastGone || V->ticks - V->behindAt >= Abandon)) {
      TESTASSERT(GET32(V->rec + V->recNew->off + REC_NUM) == V->folded);
      V->behindAt = V->ticks;
      for (i = 0; i < N; ++i)
        if (i != V->self && NAMED(V, i) < V->folded && !V->descTo[i]) {
          V->descTo[i] = V->recNew;
          ++V->c.descBehind;
        }
    }
    /* a search this seat's memory refused is owed, and taken again at
     * every tick until its memory serves it */
    for (wi = 0; wi < V->nLive + V->nKept; ++wi) {
      I = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
      for (i = 0; i < N; ++i) {
        TESTASSERT(!I->srch[i].reported || I->verdict[i]);  /* reported only with a verdict */
        if (I->srch[i].owed && !I->verdict[i]) {
          I->asmDue[i] = 1;
          LOOK(V, I);
        }
      }
    }
    for (wi = 0; wi < V->nLive; ++wi)
      if (V->live[wi]->lagUntil && V->ticks >= V->live[wi]->lagUntil) {
        V->live[wi]->lagUntil = 0;
        I = V->live[wi];
        ownSite = 1;
        goto ownBroadcast;
ownBroadcastLagDone:
        ;
      }
    /* a pass: every live instance in turn, oldest first, its agreement
     * where due and its legs, then the machines records run */
    if (V->nLive + V->nKept
#ifdef AC_TEST
     && !(V->test && V->test->holdIdle && V->test->holding)  /* -O H: no pass while -8 holds */
#endif
    ) {
      V->swPhase = SW_ACS;
      V->sRows = 0;
      V->sIx = 0;
      V->sMore = V->sNew = V->nLive && SWEEPDUE(V, V->live[0]);
      V->sN = V->sA = 0;
    }
  } else if (V->swPhase == SW_IDLE
#ifdef AC_TEST
          && !(V->test && (V->test->tickHeld || (V->test->holdIdle && V->test->holding)))
#endif
  ) {
    /* between the ticks, a pass of the agreements alone: the library's
     * sweep to every one due, oldest first, and to no leg */
#ifdef AC_TEST
    if (!V->sweepOld && !(V->sweepWait && us - V->sweepAt >= V->sweepWait))
      for (wi = 0; wi < V->nLive; ++wi)
        TESTASSERT(V->live[wi]->acsAbandoned || us - V->live[wi]->sweptUs < SWEEP_US(V->live[wi]));
#endif
    for (wi = V->sweepOld || (V->sweepWait && us - V->sweepAt >= V->sweepWait) ? 0 : V->nLive;
         wi < V->nLive && (V->live[wi]->acsAbandoned || us - V->live[wi]->sweptUs < SWEEP_US(V->live[wi])); ++wi)
      ;
    if (wi < V->nLive) {
      V->passUs = us;
      ++V->c.rowPasses;
      V->swPhase = SW_ACS;
      V->sRows = 1;
      V->sIx = wi;
      V->sMore = V->sNew = 1;
      V->sN = V->sA = 0;
    }
  }
  goto work;

  /*
   * A datagram, EV_INPUT: to the ingress framer, which counts it
   * delivered where it completes a message; every message it completed
   * is read as an arrival, then the work the arrivals left.
   */
input:
  evAuth = 0;                           /* a datagram: nothing proved */
  adr[0] = 1;
  adr[1] = 0;
  /* the arrivals drain the framer before the work, the only way out */
  pr = rsecFrmIgrPut(&V->igr, adr, dgram, dlen);
  TESTASSERT(pr);
drain:
#ifdef AC_TEST
  /* what the framer's question would have refused moved nothing here */
  if (V->test && V->test->tagPredict) {
    if (evAuth || V->test->tagMoved)
      ++V->test->tagBad;
    V->test->tagPredict = 0;
  }
#endif
  if ((blob = rsecFrmIgrGet(&V->igr, &blobLen))) {
    evAuth = 0;
    /* the link's load: a message the framer completed, by its in-tag
     * sender, ahead of every gate */
    TESTASSERT(blobLen >= 1u + blob[0] + TagSz && blob[1 + blob[0] + AC_TAG_SENDER] < N
            && blob[1 + blob[0] + AC_TAG_SENDER] != V->self);  /* Get's prefix; the gate's sender */
    SEATC(V, blob[1 + blob[0] + AC_TAG_SENDER]).recvBytes += blobLen;
    V->tickNow[2 * blob[1 + blob[0] + AC_TAG_SENDER] + 1] += blobLen;
    V->recvNow += blobLen;
    goto arrival;
  }
  goto work;

    {
      unsigned char *mb;
      unsigned char *tg;
      unsigned int ml;
      unsigned int al;
      unsigned char byte;

    arrival:
      mb = blob;
      ml = blobLen;
      evFrom = N;                       /* no sender yet: a frame refused
                                         * from its length is nobody's */
      evWin = WIN_NONE;
      evNum = 0;
      evKept = 0;
      /* ingress: [addrlen][addr][tag][lost][payload][hmac], the
       * framer's Get carrying the prefix to every message and loss */
      TESTASSERT(ml >= 1 && ml >= 1u + mb[0] + TagSz + 1u);
      al = mb[0];
      tg = mb + 1 + al;
      evTag = tg;
      evPl = tg + TagSz + 1;
      evLen = ml - (1u + al + TagSz + 1u);
      byte = tg[0];
      evKind = AC_TAG_KIND(byte);
      evValue = AC_TAG_VALUE(byte);
      evValue8 = evValue;
      evCls = AC_TAG_CLASS(byte);
      evAnnot = AC_TAG_TO_ANN(byte);
#ifdef AC_TEST
      /* the harness's adversary at the wire: the cuts and the split */
      if (V->test && V->test->ingress && !V->test->ingress(V->test->ctx, tg, evPl, evLen < HmacSz ? 0 : evLen - HmacSz)) {
        free(blob);
        goto drain;
      }
#endif
      /* the loss notification: lost set, no payload */
      if (tg[TagSz]) {
        TESTASSERT(!evLen);             /* rsecFrm.h: a loss carries none */
        ++V->c.loss;
        if (evKind == BRACHA87_BESIDE)
          ++V->c.lossUnit;
        TESTASSERT(tg[AC_TAG_SENDER] < N && tg[AC_TAG_SENDER] != V->self);  /* the gate's sender */
        ++SEATC(V, tg[AC_TAG_SENDER]).loss;
        free(blob);
        goto drain;
      }
      if (evLen < HmacSz)
        goto malformed;
      evLen -= HmacSz;
#ifdef AC_TEST
      if (V->test && V->test->tagAudit && !evAuth && tagDecide(V, tg)) {
        ++V->test->tagPred;
        V->test->tagPredict = 1;
        V->test->tagMoved = 0;
      }
#endif
      /*
       * From here the message is assumed good, a sender's word as it
       * claims, and read for what it would do, since a copy of a message
       * and the message are the same bytes and nothing in them can say
       * which: what the HMAC proves is who wrote it, and that says nothing
       * of whether this seat needs it.  Only the machine it names knows
       * that [SRC84: the argument that put BPR at the endpoint], and asking
       * costs a lookup.  What would move nothing is refused unread, its
       * proof never paid, and a copy costs the same from the network or
       * from a seat that holds the key, so the two need no telling apart.
       * Everything that would move something proves itself first (AUTHED),
       * and nothing of where a seat is is taken on less than that.  So
       * identity is the in-tag sender, proved there, never the source
       * address; a count of what is refused is of the name on it, proved or
       * not.
       */
      evFrom = tg[AC_TAG_SENDER];
      evX = tg[AC_TAG_BA];
      evS = tg[AC_TAG_INIT];
      evRound = tg[AC_TAG_ROUND];
      evName = tg + AC_TAG_NAME;
      TESTASSERT(evFrom < N && evFrom != V->self);  /* the gate keys on the sender byte */
      if (evX >= N
       || (AC_TAG_ANN(byte) && evKind != BRACHA87_READY && evKind != BRACHA87_ECHO)
       || (evKind == BRACHA87_ECHO && (AC_TAG_ANN(byte) & 2)))
        goto malformed;
      /* the tag's gates, before the row is routed: a row held ahead has
       * passed them */
      switch (evCls) {
      case AC_CLS_ACS:
        if (evRound < 1 || evRound > Rounds || evS >= N || evLen
         || evKind == BRACHA87_BESIDE)
          goto malformed;
        if (evKind == BRACHA87_INITIAL && evFrom != evS)
          goto notInitiator;
        break;
      case AC_CLS_DIST:
        /* bits 2-3: HOLDING in bit 2 on a READY, the part in bit 2 on a
         * BESIDE, else none */
        if (evRound || evS != evX || (evValue & 2)
         || (evValue && evKind != BRACHA87_READY && evKind != BRACHA87_BESIDE)
         || (evKind != BRACHA87_BESIDE && evLen != CommitSz))
          goto malformed;
        if ((evKind == BRACHA87_INITIAL || evKind == BRACHA87_BESIDE) && evFrom != evX)
          goto notInitiator;
        break;
      case AC_CLS_LEG:
        /* bits 2-3: HOLDING in bit 2 on a READY, the part on a BESIDE,
         * else none */
        if (evRound || evS == evX || evS >= N
         || (evKind == BRACHA87_BESIDE ? evValue > AC_PART_DATA : (evValue & 2))
         || (evValue && evKind != BRACHA87_READY && evKind != BRACHA87_BESIDE)
         || (evKind != BRACHA87_BESIDE && evLen != CommitSz)
         || (evKind == BRACHA87_BESIDE && evX == V->self))  /* this seat dealt its own
                                                             * unit: no leg carries it back */
          goto malformed;
        if ((evKind == BRACHA87_INITIAL || evKind == BRACHA87_BESIDE) && evFrom != evS)
          goto notInitiator;
        break;
      case AC_CLS_RCV:
        /* the recover leg (X, S) to the returner R, the round byte: S
         * and R distinct, the row between them, this seat one of them;
         * bits 2-3 as on class 2, the description the third part; a
         * description is a bitmap and up to every seat's value; no leg
         * of R's own value goes to R */
        if (evRound >= N || evS >= N || evS == evRound
         || (evFrom != evS && evFrom != evRound) || (V->self != evS && V->self != evRound)
         || evX == evRound
         || (evKind == BRACHA87_BESIDE ? evValue > AC_PART_DESC : (evValue & 2))
         || (evValue && evKind != BRACHA87_READY && evKind != BRACHA87_BESIDE)
         || (evKind != BRACHA87_BESIDE && evLen != CommitSz)
         || (evKind == BRACHA87_BESIDE && evValue == AC_PART_DESC && (evLen < BITS(N) || evLen > DESC_MAX)))
          goto malformed;
        if ((evKind == BRACHA87_INITIAL || evKind == BRACHA87_BESIDE) && evFrom != evS)
          goto notInitiator;
        break;
      }
      /* the position, by its name: the chain hash before it, which this
       * seat minted at the fold before it [Bracha87 Section 3: all
       * messages of a broadcast tagged (p, k), raised to the chain] */
      kn.k0 = evName[0];
      kn.key = evName + 1;
      kn.seq = 0;
      if (!(tn = tLow(&V->liveName, &kn)) || tCmp(&V->liveName, &kn, tn)) {
        unsigned long o;
        unsigned char part;
        unsigned char nm;               /* the tag byte's naming bits */
        unsigned char an;               /* and its annotation bits */

        /* not live here.  A row naming a record this seat holds is
         * evidence for that position's machines (below); a name this
         * seat cannot place moves nothing: a seat ahead of this one and
         * one behind its oldest record both send such names */
        part = evKind == BRACHA87_BESIDE;
        if (part)
          ++V->c.routedUnit;
        evWin = WIN_HELD;
        kn.k0 = evName[0];
        kn.key = evName + 1;
        kn.seq = 0;
        rx = 0;
        if ((tn = tLow(&V->recName, &kn)) && !tCmp(&V->recName, &kn, tn))
          rx = tn->own;
        /* the chain ended here, its last link gone from the live window an
         * abandon ago: no row starts a recover leg of this seat's, whatever
         * it names, and no row is held for a position no seat launches, so
         * no seat keeps another alive.  A record's machines go on to their
         * count or an abandon past a late unit's last new part.  Until then
         * a row naming the last link's record, as any record's, starts
         * recover legs: what carries a seat behind to the end */
        if (END_SHUT(V) && (!rx || !rx->kept)) {
          ++V->c.endRefused;
          free(blob);
          goto drain;
        }
        if (rx) {
          struct inst *k;
          struct dist *d;
          const unsigned char *r;
          const unsigned char *mp;
          unsigned char *kt;
          unsigned int m;
          unsigned int x;
          unsigned int shl;
          int past;                     /* its sender's word: nothing owed it here */

          o = rx->off;
          r = V->rec + o;
          ++V->c.recorded;
          evWin = WIN_RECORD;
          evNum = GET32(r + REC_NUM);
          /* a row under a position this seat retains is evidence, and
           * what deals with it is a recover leg, whose state is the
           * record's, rebuilt from it -- the subset, every member's
           * agreed value, this seat's unit of each, the book at the
           * launch.  A recover leg's row is fed to its machine, the
           * initiator's INITIAL opening one here.  Any other row is its
           * sender's, and where no recover leg of this seat's runs
           * toward it the set starts.  The agreement and its legs are
           * not run again: recovery has no consensus to reach.
           *
           * The machines are gone, so the question a live machine answers
           * for a copy goes to what is retained: is anything owed?  Not
           * to a seat whose own proven word says it has gone past: a
           * correct seat names a position only after its launch gate, so
           * only with a verdict on every member of the one before, and it
           * lacks nothing of any position before the one it last named.
           * Nor to a seat that said HOLDING on a recover leg of all this
           * seat holds (done), until it holds more; and to a seat this
           * record holds nothing to carry to, its description alone (below),
           * once a tick, read from the record, its machines not rebuilt
           * again.  What
           * it sends under the record,
           * then, this seat's or the network's copy of its old word, moves
           * nothing and is refused unread, whatever it costs to have
           * retained.  So no copy, however old, buys a proof, a machine or
           * a send from a record but toward the one position a seat is
           * still at, but as below.  A part of a member whose assembly this seat keeps
           * is that assembly's, whoever carries it.  And a dealer's part
           * the record lacks is taken whether its machines are here or not,
           * each new part holding them an abandon for the rest (lateAt): a
           * copy of it costs a proof and at times a kept instance, a part
           * alone goes with them if the rest never comes, and a whole unit
           * lapses the words above, so a seat's next row may start legs */
          k = rx->kept;
          past = evNum < NAMED(V, evFrom) || (rx->done[evFrom >> 3] >> (evFrom & 7) & 1);
          /* a DIST data part from a seat not its dealer went to notInitiator */
          TESTASSERT(evCls != AC_CLS_DIST || evKind != BRACHA87_BESIDE || evFrom == evX);
          if (evCls == AC_CLS_RCV
              ? !k && (evS == V->self || evKind != BRACHA87_INITIAL
                    || (rx->done[BITS(N) + (evFrom >> 3)] >> (evFrom & 7) & 1))
              : past && !(evKind == BRACHA87_BESIDE
                       && (k ? (k->srch[evX].kept && !k->srch[evX].reported)
                            || (evCls == AC_CLS_DIST && LATE_UNIT(k, evX))
                             : evCls == AC_CLS_DIST && recLacks(V, rx, evX, evValue)))) {
#ifdef AC_TEST
            /* -O E's z: a row that would draw a description, past the end's abandon: none said */
            if (V->test && evCls != AC_CLS_RCV && END_SHUT(V) && DESC_OWED(V, rx, evFrom, evKind, evNum))
              trace(V, evNum, "a description asked by %u past the end's abandon", evFrom);
#endif
            ++V->c.copy;
            ++SEATC(V, evFrom).resent;
            if (evCls != AC_CLS_RCV && DESC_OWED(V, rx, evFrom, evKind, evNum) && !END_SHUT(V) && AUTHED()) {
              DESC_AT(V, evFrom) = V->ticks + 1;
              V->descTo[evFrom] = rx;
            }
            free(blob);
            goto drain;
          }
          /* a recover leg's INITIAL under a value other than the one recorded
           * is discarded on the record, before a proof or a kept instance */
          if (evCls == AC_CLS_RCV && evKind == BRACHA87_INITIAL && !k
           && (!(V->rec[rx->off + REC_HASVAL + (evX >> 3)] & (1 << (evX & 7)))
            || memcmp(evPl, V->rec + rx->off + REC_VALS + evX * CommitSz, CommitSz))) {
            ++V->c.initOther;
            ++SEATC(V, evFrom).initOther;
#ifdef AC_TEST
            if (V->test && V->rec[rx->off + REC_HASVAL + (evX >> 3)] & (1 << (evX & 7)))
              ++V->test->recValOther;
#endif
            free(blob);
            goto drain;
          }
          if ((!k || !k->loaded) && !AUTHED()) {
            free(blob);
            goto drain;
          }
          if (!(k = rx->kept)) {
            if (past && evCls != AC_CLS_RCV)
              ++V->c.latePast;
            if (V->nKept == V->keptCap) {
              struct inst **grown;

              if (!(grown = TESTALLOC(V, AC_MEM_ROW, 0, realloc(V->kept, (V->keptCap ? 2 * V->keptCap : KEPT_FIRST(V)) * sizeof (*grown)))))
                goto rowMem;
              V->kept = grown;
#ifdef AC_TEST
              /* -O k:n: a growth past the first room */
              if (V->test && V->keptCap)
                ++V->test->keptGrown;
#endif
              V->keptCap = V->keptCap ? 2 * V->keptCap : KEPT_FIRST(V);
            }
            kt = 0;
            if (!(k = TESTALLOC(V, AC_MEM_ROW, 1, calloc(1, sizeof (*k)))) || !(kt = TESTALLOC(V, AC_MEM_ROW, 2, calloc(1, INST_TAB_SZ)))) {
              free(k);
              goto rowMem;
            }
            instCarve(S, k, kt);
            k->num = GET32(r + REC_NUM);
            memcpy(k->prev, r + REC_NAME, CommitSz);
            memcpy(k->link, r + REC_LINK, CommitSz);
            memcpy(k->subset, r + REC_SUBSET, BITS(N));
            for (i = 0; i < N; ++i) {
              if (BKR94ACS_BIT_TST(k->subset, i))
                ++k->subsetCnt;
              if (r[REC_HASVAL + (i >> 3)] & (1 << (i & 7))) {
                memcpy(VAL(k, i), r + REC_VALS + i * CommitSz, CommitSz);
                k->hasVal[i] = 1;
              }
              k->gen[i] = GET32(r + REC_GEN + 4 * i);
              memcpy(ROOT(k, i), r + REC_ROOT + i * SignSz, SignSz);
              memcpy(ROOTNEXT(k, i), r + REC_ROOTN + i * SignSz, SignSz);
              k->hasNext[i] = (r[REC_HASN + (i >> 3)] >> (i & 7)) & 1;
              k->verdict[i] = AC_PASS;      /* reported at its fold here: nothing assembles again */
              k->srch[i].reported = 1;
            }
            k->haveSubset = k->stepped = 1;
            k->reported0 = 1;
            k->endTick = V->ticks;
            k->rx = rx;
            rx->kept = k;
            V->kept[V->nKept++] = k;
          }
          if (!k->loaded) {
            /* this seat's unit of each member, where the position's end
             * let it go */
            for (mp = r + REC_HDR, m = 0; m < GET16(r + REC_MEMB); ++m) {
              x = mp[RM_SEAT];
              shl = GET32(mp + RM_SHLEN);
              d = &k->dist[x];
              if (x == V->self) {
                /* its own proposal's header, as the launch held it: a
                 * leg of it carries no unit back, so its BESIDE is this
                 * seat's own word under its own apex */
                memcpy(d->apex, mp + RM_APEX, CommitSz);
                memcpy(d->origHash, mp + RM_APEX + CommitSz, CommitSz);
                memcpy(d->sssRoot, mp + RM_APEX + 2 * CommitSz, CommitSz);
                memcpy(d->rsecRoot, mp + RM_APEX + 3 * CommitSz, CommitSz);
                d->kind = mp[RM_KIND] & (RM_END - 1);
                d->end = (mp[RM_KIND] & RM_END) != 0;
                d->underNext = mp[RM_NEXT];
                d->shardLen = shl;
                d->sign = d->held = 1;
              } else if (!d->sig) {
                if (!(d->sig = TESTALLOC(V, AC_MEM_ROW, 3, malloc(SigLen))) || (!mp[RM_KIND] && shl && !(d->shard = TESTALLOC(V, AC_MEM_ROW, 4, malloc(shl))))) {
                  /* the members loaded so far stay; the next row loads
                   * the rest */
                  free(d->sig);
                  d->sig = 0;
                  goto rowMem;
                }
                memcpy(d->apex, mp + RM_APEX, CommitSz);
                memcpy(d->origHash, mp + RM_APEX + CommitSz, CommitSz);
                memcpy(d->sssRoot, mp + RM_APEX + 2 * CommitSz, CommitSz);
                memcpy(d->rsecRoot, mp + RM_APEX + 3 * CommitSz, CommitSz);
                memcpy(d->succ, mp + RM_APEX + 4 * CommitSz, SignSz);
                memcpy(d->sig, mp + RM_HDR, SigLen);
                d->off = mlsEgOf(SignH, d->sig, SigLen) - 1; /* verified when recorded */
                if (!mp[RM_KIND]) {
                  memcpy(d->unit, mp + RM_HDR + SigLen, MVAL_LEN);
                  memcpy(d->sssProof, mp + RM_HDR + SigLen + MVAL_LEN, PfSz);
                  memcpy(d->rsecProof, mp + RM_HDR + SigLen + MVAL_LEN + PfSz, PfSz);
                  if (shl)
                    memcpy(d->shard, mp + RM_HDR + SigLen + MVAL_LEN + 2 * PfSz, shl);
                }
                d->kind = mp[RM_KIND] & (RM_END - 1);
                d->end = (mp[RM_KIND] & RM_END) != 0;
                d->underNext = mp[RM_NEXT];
                d->shardLen = shl;
                d->sign = 1;
                d->held = d->kind || shl;
              }
              mp += RM_HDR + SigLen + RM_BODY(mp[RM_KIND], x == V->self, shl);
            }
            k->loaded = 1;
          }
          I = k;
          /* past the end's abandon no row starts a recover leg of this
           * seat's */
          if (evCls != AC_CLS_RCV && !END_SHUT(V) && !past) {
            for (i = 0; i < N; ++i)
              if (ROUT(I, i, evFrom).f && !(bracha87Fig1State(ROUT(I, i, evFrom).f) & BRACHA87_F1_ABANDONED))
                break;
            if (i == N) {
              /* the legs at their count were heard: nothing is owed it */
              if (recHeard(V, I, evFrom)) {
#ifdef AC_TEST
                /* -o's release: this seat's first record of the word */
                if (V->test && !(rx->done[evFrom >> 3] >> (evFrom & 7) & 1))
                  trace(V, I->num, "%u owed nothing, held with the record: its word", evFrom);
#endif
                rx->done[evFrom >> 3] |= 1 << (evFrom & 7);
                ++V->c.copy;
                ++SEATC(V, evFrom).resent;
              } else {
                if (!AUTHED()) {
                  free(blob);
                  goto drain;
                }
                goto rcvLaunch;
              }
            }
          }
          /* back from rcvLaunch the block's own locals are gone: I and
           * the row's ev* carry on */
rcvLaunched:
          /* a recover leg's row to its machine; a part of a unit of a
           * member whose assembly the record keeps, to that assembly
           * [Bracha87 Section 2.1: "including those received at
           * previous steps"]; a part of the unit of an agreed member this
           * seat lacks, however late; where it is of this seat's own unit,
           * which the record written at the position's end lacks, a newer
           * copy of the record at the head takes it; the rest is noise here */
          TESTASSERT(evKind != BRACHA87_BESIDE || evCls != AC_CLS_ACS);  /* malformed at the gate */
          if (evCls == AC_CLS_RCV
           || (evKind == BRACHA87_BESIDE && I->srch[evX].kept && !I->srch[evX].reported)
           || (evKind == BRACHA87_BESIDE && evCls == AC_CLS_DIST && LATE_UNIT(I, evX))) {
            if (evKind == BRACHA87_BESIDE) {
              --V->c.routedUnit;
              evKept = I->srch[evX].kept && !I->srch[evX].reported ? I : 0;
            }
            dispatchSite = SITE_ARRIVAL;
            goto dispatch;
          }
          free(blob);
          goto drain;
          /* what a row would have this seat build, a kept position or
           * its legs, this seat's memory refused: the row is not taken,
           * and its sender's sweep brings it again.  A seat stops for
           * no row */
rowMem:
          ++V->c.rowMem;
          free(blob);
          goto drain;
        }
        /* a name neither live nor recorded here -- not minted yet, let
         * go past the retention, or no position's: a row received at a
         * previous step, held to count when the name is minted
         * [Bracha87 Section 3: stored by p till round k], and the
         * lossless reconciliation carries a part as routed until then.
         * One message of a type per sender a position, as the figure
         * holds: a row whose tag names a held row's name, class, kind,
         * agreement, round, initiator and sender is that message again,
         * whatever it carries -- the first is kept, with its value and
         * payload, and the annotations the later one carries are taken,
         * since the library records nothing of a duplicate but those
         * and they only ever set.  A sender's rows of one shape under
         * other names are its positions ahead of this seat, and it
         * sends for its live window of them, which this seat's own says
         * nothing of: a seat held at one position has a window of one
         * while its senders' run on.  A position stays live about an
         * abandon, so that many names are held and the rest are its
         * sweep's to bring again.  So what is held is bounded by the
         * shape of a position and the abandon, never by what a sender
         * chooses to say.  A BESIDE's part is in the
         * tag's bits 2-3 and stays in the name; a READY's HOLDING
         * there, outside class 0, is an annotation; class 0's BA value
         * there is the first's */
        nm = evKind == BRACHA87_BESIDE ? 0x3f : 0x33;
        an = 0xc0 | (evCls && evKind == BRACHA87_READY ? 0x04 : 0);
        /* the sender's rows of this shape, in name order, from the
         * least name: this name among them is this message again */
        memcpy(kb, tg + 1, AC_TAG_NAME - 1);
        memset(kb + AC_TAG_NAME - 1, 0, CommitSz);
        kn.k0 = byte & nm;
        kn.key = kb;
        kn.seq = 0;
        for (sx = 0, tn = tLow(&V->ahShape, &kn); tn && tn->k0 == kn.k0 && !memcmp(tn->key, kb, AC_TAG_NAME - 1);) {
          ah = tn->own;
          if (!memcmp(AHEAD_NAME(ah), evName, CommitSz)) {
            if (byte & an & ~AHEAD_TAG(ah)[0]) {
              if (!AUTHED()) {
                free(blob);
                goto drain;
              }
              AHEAD_TAG(ah)[0] |= byte & an;  /* outside the naming bits: the keys stand */
            } else
              ++V->c.copy;
            ++V->c.aheadDup;
            ++SEATC(V, evFrom).resent;
            /* a description said again, T distinct seats' held under its
             * name: a position past this seat's is folded elsewhere and
             * its sender has not heard this seat name it, so the word is a
             * reason to launch again.  A seat that folds its next on its
             * own agreement, the descriptions held since before it
             * launched, has no other where the chain idles */
            if (!V->aheadNew && evCls == AC_CLS_RCV && evKind == BRACHA87_BESIDE && AC_TAG_VALUE(byte) == AC_PART_DESC) {
              unsigned int c;

              kn.k0 = evName[0];
              kn.key = evName + 1;
              DESC_SEATS(V, c, tn, kn);
              if (c >= Threshold && AUTHED()) {
                V->aheadNew = 1;
#ifdef AC_TEST
                if (V->test)
                  ++V->test->saidAgain;
#endif
              }
#ifdef AC_TEST
              else if (V->test && c >= Threshold)
                ++V->test->saidFalse;
#endif
            }
            free(blob);
            goto drain;
          }
          ++sx;
          tn = tNext(tn);
        }
        if (sx > Abandon) {
          /* the abandon's count and one more: what a sender's live
           * window sends, and the position past it a seat behind may
           * walk into */
          ++V->c.aheadFull;             /* the part stays counted as routed */
          ++SEATC(V, evFrom).heldFull;
          /* nothing is held of it, so it can only say a sender is further
           * on: its word on that, one a tick */
          if (V->rowTick[evFrom] != V->ticks + 1 && AUTHED()) {
            V->rowTick[evFrom] = V->ticks + 1;
            V->aheadNew = 1;
          }
          free(blob);
          goto drain;
        }
        if (!AUTHED()) {
          free(blob);
          goto drain;
        }
        if (!(ah = TESTALLOC(V, AC_MEM_AHEAD, 0, malloc(sizeof (*ah))))) {
          ++V->c.aheadMem;              /* this seat's memory: its sender re-sends it */
          V->aheadNew = 1;
          free(blob);
          goto drain;
        }
        ah->b = blob;
        ah->len = ml;
        ah->part = part;
        ah->byName.k0 = evName[0];
        ah->byName.key = AHEAD_NAME(ah) + 1;
        ah->byName.seq = ++V->ahSeq;
        ah->byName.own = ah;
        ah->byShape.k0 = byte & nm;
        ah->byShape.key = AHEAD_TAG(ah) + 1;
        ah->byShape.seq = 0;
        ah->byShape.own = ah;
        tIns(&V->ahName, &ah->byName);
        tIns(&V->ahShape, &ah->byShape);
        ah->byDesc.own = 0;
        if (evCls == AC_CLS_RCV && evKind == BRACHA87_BESIDE && AC_TAG_VALUE(byte) == AC_PART_DESC) {
          ah->byDesc.k0 = evName[0];
          ah->byDesc.key = AHEAD_NAME(ah) + 1;
          ah->byDesc.seq = (unsigned long)AHEAD_TAG(ah)[AC_TAG_SENDER] << 8 | evX;
          ah->byDesc.own = ah;
          tIns(&V->ahDesc, &ah->byDesc);
        }
        ++V->nAhead;
        ++V->c.future;
        ++SEATC(V, evFrom).held;
        V->aheadNew = 1;
        goto drain;
      }
      I = tn->own;
      ++I->gets;
      evWin = WIN_LIVE;
      evNum = I->num;
      if (evAuth) {
        ++SEATC(V, evFrom).live;
        SEATC(V, evFrom).liveTick = V->ticks;
        if (evNum > NAMED(V, evFrom))
          NAMED(V, evFrom) = evNum;
      }
      /* folded here and its agreement let go, its record not yet written:
       * a row of the agreement, from a seat that has named no later
       * position, is the evidence a record's is, and what it lacks is
       * here already -- the subset, every member's agreed value, this
       * seat's units -- so the recover legs start from the live position.
       * Once a seat: a leg made here is never made again here, so no
       * seat holds the position live more than an abandon past its last
       * leg, and past that the record answers */
      if (I->stepped && I->acsAbandoned && (evCls == AC_CLS_ACS || evCls == AC_CLS_DIST)
       && evNum >= NAMED(V, evFrom)) {
        /* with no unit to carry it, this seat's description alone, once
         * a tick, so a copy of the row buys no proof until the next */
        for (sx = i = 0; i < N && !ROUT(I, i, evFrom).f; ++i)
          if (BKR94ACS_BIT_TST(I->subset, i) && i != evFrom && I->dist[i].held && VALMATCH(VAL(I, i), &I->dist[i]))
            sx = 1;
        if (i == N && (sx || I->descAt[evFrom] != V->ticks + 1)) {
          if (!AUTHED()) {
            free(blob);
            goto drain;
          }
          goto rcvLaunch;
        }
      }
rcvLaunchedLive:
      dispatchSite = SITE_ARRIVAL;
      goto dispatch;
arrivalDone:
      /* a part proved for a kept assembly, whatever its gates then said, and
       * where it is of this seat's own unit, which the record may lack, the
       * record is due anew: its copy takes only what is held */
      if (evKept && evAuth) {
        if (evCls == AC_CLS_DIST || (evCls == AC_CLS_RCV && evX == evS))
          evKept->recDue = 1;
        ++V->c.placed;
        if (V->ticks - evKept->endTick > V->c.placedAfter)
          V->c.placedAfter = V->ticks - evKept->endTick;
      }
      free(blob);
      goto drain;

    notInitiator:
      ++V->c.notInitiator;
      ++SEATC(V, evFrom).notInitiator;
      free(blob);
      goto drain;

    malformed:
      ++V->c.malformed;
      TESTASSERT(evFrom != V->self);        /* the gate refuses its name; its queue is well formed */
      if (evFrom < N)
        ++SEATC(V, evFrom).malformed;
      trace(V, 0, "malformed: byte=%02x class %u %s X=%u round=%u S=%u from=%u (%u bytes)",
            byte, evCls, kindName(evKind), evX, evRound, evS, evFrom, evLen);
      free(blob);
      goto drain;
    }

    /*
     * RECOVER: a row of seat evFrom's names the position I this seat
     * retains, or holds live with its agreement let go, and no recover
     * leg of this seat's runs toward it there.
     * For every member X of the subset whose unit this seat holds under
     * X's agreed value, its own among them, one bracha87Fig1 point to
     * point, n = 2 and t = 0, this seat its initiator and evFrom the
     * other process: v = X's agreed value, and beside it this seat's
     * unit of X -- the exchange unit re-masked for evFrom, or for its
     * own value the distribution's unit to evFrom -- and the position's
     * description, the subset and every member's agreed value.  It is
     * the exchange carried to one seat, with what the agreement decided
     * beside it; X's own value goes to no recover leg to X, which dealt
     * it.  A leg at its abandon count, silent, is made anew: the same v
     * and the same bytes beside it, so the fresh one says what the first
     * did.  Back to the row.
     */
  rcvLaunch:
    rcvMade = 0;
    for (i = 0; i < N; ++i) {
      TESTASSERT(!BKR94ACS_BIT_TST(I->subset, i) || I->hasVal[i]);  /* a member's value, from the subset */
      if (!BKR94ACS_BIT_TST(I->subset, i) || i == evFrom || !I->dist[i].held
       || !VALMATCH(VAL(I, i), &I->dist[i]))
        continue;
      g = &ROUT(I, i, evFrom);
      if (g->f) {
        TESTASSERT(!g->owed && !(V->eActive && V->eGate && V->eG == g));
#ifdef AC_TEST
        if (V->test && V->eActive)
          ++V->test->remakeInHand;
#endif
        /* the replies it owed go with it, as the keep's do: a fresh
         * machine holds no echo or ready to reply with */
        for (lgBit = 2 * (g - I->leg), lgTo = 0; lgTo < N; ++lgTo) {
          I->rDueG[lgTo] -= !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (1 << (lgBit & 7)))
                          + !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (2 << (lgBit & 7)));
          I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] &= ~(3 << (lgBit & 7));
        }
        free(g->f);
        memset(g, 0, sizeof (*g));
        --I->legCnt;
        --I->legGone;
      }
      if (!(g->f = TESTALLOC(V, AC_MEM_ROW, 5, calloc(1, bracha87Fig1Sz(1, CommitSz - 1, 1))))) {
        /* this seat's memory: no leg toward it for this member, the
         * returner's next row asking again */
        ++V->c.rowMem;
        ++rcvMade;
        I->rcvMem = 1;
        continue;
      }
      /* the parameters are in range and the machine fresh, its initiator
       * this seat (bracha87Fig1.h) */
      pr = bracha87Fig1Init(g->f, 1, 0, CommitSz - 1, 1, 0, 0, Abandon, 1);
      TESTASSERT(!pr);
      g->swept = g->said = us;
      pr = bracha87Fig1Initiator(g->f, VAL(I, i));
      TESTASSERT(!pr);
      ++rcvMade;
      ++I->legCnt;
      ++V->c.recoverStarts;
      trace(V, I->num, I->rx ? "a row of %u names this retained position: recover leg (X=%u) toward it"
                             : "a row of %u names this position, let go here: recover leg (X=%u) toward it", evFrom, i);
      memcpy(g->v, VAL(I, i), CommitSz);
      g->fed = FED_BOTH;
      g->owed = OWED(BRACHA87_INITIAL);
      ++I->gOwed;
      OWES(V, I);
      fX = i;
      fS = V->self;
      bracha87Fig1Input(g->f, BRACHA87_INITIAL, 0, VAL(I, i), 0, f1out);
      nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, 0, 0, 0, f1out);
      f1site = SITE_RCV;
      goto runF1;
rcvLegDone:
      ;
    }
    /* this record holds nothing to carry it: so it stays, until it holds
     * something, for what a copy of this row would ask next, and no leg
     * runs, for a seat with no unit of X has no word on X.  It folded the
     * position all the same, and a seat with no subset counts descriptions
     * from distinct seats, so its description is owed alone.  No HOLDING
     * can answer what no leg carries, so what that seat says next from
     * the position it is at asks again */
    if (!I->rx) {
      if (!rcvMade) {
        I->descAt[evFrom] = V->ticks + 1;
        I->descDue[evFrom] = 1;
        REPLIES(V, I, evFrom);
      }
      goto rcvLaunchedLive;             /* a live position's: its record says the rest */
    }
    if (!rcvMade) {
#ifdef AC_TEST
      /* -o's release: this seat's first record of it */
      if (V->test && !(I->rx->done[evFrom >> 3] >> (evFrom & 7) & 1))
        trace(V, I->num, "%u owed nothing, held with the record: nothing to carry it", evFrom);
#endif
      I->rx->done[evFrom >> 3] |= 1 << (evFrom & 7);
      I->rx->done[2 * BITS(N) + (evFrom >> 3)] |= 1 << (evFrom & 7);
      DESC_AT(V, evFrom) = V->ticks + 1;
      V->descTo[evFrom] = I->rx;
    }
    goto rcvLaunched;

  work:
    for (;;) {
      if (V->qHead < V->qTail) {
        struct msg *m;

        m = &V->q[V->qHead++];
        if ((wi = m->inst - LIVE_NUM(V, 0)) >= V->nLive)
          for (wi = V->nLive; wi < V->nLive + V->nKept && V->kept[wi - V->nLive]->num != m->inst; ++wi)
            ;
        TESTASSERT(wi < V->nLive + V->nKept);  /* let go only from the drained loop's exits */
        I = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
        TESTASSERT(I->num == m->inst);
        evCls = AC_TAG_CLASS(m->byte);
        evKind = AC_TAG_KIND(m->byte);
        evValue = AC_TAG_VALUE(m->byte);
        evValue8 = evValue;
        evAnnot = AC_TAG_TO_ANN(m->byte);
        evX = m->process;
        evRound = m->round;
        evS = m->initiator;
        evFrom = V->self;
        evPl = m->v;
        evLen = CommitSz;
        evTag = 0;                      /* no arrival: no tag, landed in no */
        evWin = WIN_NONE;               /* window, names no position */
        evNum = 0;
        evAuth = 1;
        dispatchSite = SITE_HANDBACK;
        goto dispatch;
handbackDone:
        continue;
      }
      V->qHead = V->qTail = 0;
      /* the rows held ahead of a launch, those naming a live position
       * now: read as arrivals, each through the same gates, one a call
       * as acInput takes one datagram, so the caller reads its socket
       * between them and acWork says the next is due now */
      if (V->aheadDue && rpN)
        V->aheadMore = 1;
      else if (V->aheadDue) {
        /* the first held under a live name, in its arrival order */
#ifdef AC_TEST
        for (sx = 0; sx < LIVE_AT(V, V->aheadAt); ++sx) {
          kn.k0 = V->live[sx]->prev[0];
          kn.key = V->live[sx]->prev + 1;
          kn.seq = 0;
          TESTASSERT(!(tn = tLow(&V->ahName, &kn)) || tn->k0 != kn.k0 || memcmp(tn->key, kn.key, CommitSz - 1));
        }
#endif
        for (ah = 0, sx = LIVE_AT(V, V->aheadAt); !ah && V->nAhead && sx < V->nLive; ++sx) {
          kn.k0 = V->live[sx]->prev[0];
          kn.key = V->live[sx]->prev + 1;
          kn.seq = 0;
          if ((tn = tLow(&V->ahName, &kn)) && tn->k0 == kn.k0 && !memcmp(tn->key, kn.key, CommitSz - 1))
            ah = tn->own;
        }
        if (ah) {
          V->aheadAt = LIVE_NUM(V, sx - 1);
          tDel(&V->ahName, &ah->byName);
          tDel(&V->ahShape, &ah->byShape);
          if (ah->byDesc.own)
            tDel(&V->ahDesc, &ah->byDesc);
          blob = ah->b;
          blobLen = ah->len;
          if (ah->part)
            --V->c.routedUnit;
          free(ah);
          --V->nAhead;
          ++V->c.replayed;
          if (++rpN > V->c.replayMost)
            V->c.replayMost = rpN;
          evAuth = 1;                   /* proved when it was held */
          goto arrival;
        }
        V->aheadDue = 0;
      }
#ifdef AC_TEST
      for (wi = 0; !V->subsetDue && wi < V->nLive + V->nKept; ++wi)
        TESTASSERT(!(wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive])->subsetDue);
#endif
      for (wi = V->subsetDue ? 0 : V->nLive + V->nKept; wi < V->nLive + V->nKept
                   && !(wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive])->subsetDue; ++wi)
        ;
      V->subsetDue = wi < V->nLive + V->nKept;
      if (!lMem && wi < V->nLive + V->nKept) {
        I = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
        /*
         * Exchange, at SUBSET: for every member X and every S != X one
         * leg (X, S), live until its abandon count.  This seat
         * initiates (X, self) only holding X's unit under the value
         * this seat accepted for X: v = its apex, the unit re-masked
         * per recipient beside the INITIAL (X alone gets the INITIAL:
         * it dealt the unit), self fed straight back.  A unit or a
         * value landing after SUBSET runs this again, so a leg starts
         * when its condition is met, whenever that is.  A record's
         * assembly launches none: a link the retention holds is
         * recovered, never exchanged again.
         */
        I->subsetDue = 0;
        if (I->rx)
          continue;
        for (i = 0; i < N; ++i) {
          if (!BKR94ACS_BIT_TST(I->subset, i))
            continue;
          TESTASSERT(I->hasVal[i]);     /* a member's value, from the subset */
          for (j = 0; j < N; ++j) {
            struct gate *gg;

            if (j == i)
              continue;
            gg = &LEG(I, i, j);
            if (gg->f)
              continue;
            TESTASSERT(j != V->self || i != V->self);  /* i == j skipped above */
            if (j == V->self && (!I->dist[i].held || !VALMATCH(VAL(I, i), &I->dist[i])))
              continue;
            if (!(gg->f = TESTALLOC(V, AC_MEM_OWN, 0, calloc(1, bracha87Fig1Sz(N - 1, CommitSz - 1, MaxByz + 1))))) {
              /* this seat's memory refused it: the legs made stand, and
               * the rest wait for the seat's next call */
              I->subsetDue = V->subsetDue = 1;
              ++V->c.ownMem;
              lMem = 1;
              goto legsMem;
            }
            pr = bracha87Fig1Init(gg->f, N - 1, MaxByz, CommitSz - 1, MaxByz + 1, j, V->self, Abandon, 1);
            TESTASSERT(!pr);            /* its refusals are parameters derive validated */
            gg->swept = gg->said = gg->made = us;
            gg->cycled = 0;
            ++I->legCnt;
            if (j != V->self)
              continue;
            pr = bracha87Fig1Initiator(gg->f, VAL(I, i));
            TESTASSERT(!pr);            /* the initiator, once, at its start */
            memcpy(gg->v, VAL(I, i), CommitSz);
            gg->fed = FED_BOTH;
            trace(V, I->num, "leg (X=%u S=%u) launched", i, j);
            gg->owed = OWED(BRACHA87_INITIAL);
            ++I->gOwed;
            OWES(V, I);
            g = gg;
            fX = i;
            fS = j;
            bracha87Fig1Input(g->f, BRACHA87_INITIAL, V->self, VAL(I, i), 0, f1out);
            nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, V->self, 0, 0, f1out);
            f1site = SITE_LAUNCH;
            goto runF1;
launchLegDone:
            ;
          }
        }
        continue;
      }
      break;
    }

legsMem:
    /* at each link marked since the last look, oldest first: its members'
     * assembly, its fold, its reports.  What each reads moves at a part
     * held, at the subset, at a verdict, which is had here, and at the
     * passes owed and last, each marking it */
#ifdef AC_TEST
    for (wi = 0; wi < V->nLive + V->nKept; ++wi) {
      unsigned int leaf;

      I = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
      TESTASSERT(!I->look || V->look);
      if (I->look)
        continue;
      for (i = 0; i < N; ++i)
        TESTASSERT(!I->asmDue[i] && (!I->haveSubset || !BKR94ACS_BIT_TST(I->subset, i) || i == V->self
                                     || I->srch[i].reported || !I->verdict[i]));
      TESTASSERT(I->reported0 || !I->stepped);
      if (!I->haveSubset || I->stepped)
        continue;
      for (i = 0; i < N; ++i) {
        if (!BKR94ACS_BIT_TST(I->subset, i) || i == V->self || (I->dist[i].sign && VALMATCH(VAL(I, i), &I->dist[i])))
          continue;
        for (leaf = 0; leaf < N - 1 && !(EXCH(I, i, leaf).sign && VALMATCHX(VAL(I, i), &EXCH(I, i, leaf))); ++leaf)
          ;
        if (leaf == N - 1)
          break;
      }
      TESTASSERT(i < N);                /* a member with no sign part under its value */
    }
#endif
    for (wi = V->look ? 0 : V->nLive + V->nKept, V->look = 0; wi < V->nLive + V->nKept; ++wi) {
    I = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
    if (!I->look)
      continue;
    I->look = 0;

    /*
     * Assemble: a part of X landed, or SUBSET, and only once this
     * seat's ACS is COMPLETE with X in the subset: nothing acts on a
     * value before the agreement on it.  What the agreed hash is, the
     * sign part held under it says: a rotation or a noop is public and
     * whole in any one, and is X's word at that.  A payload's pool is
     * every part held under that apex -- a share from each held sign
     * part, a shard from each held shard, the own unit's at this seat's
     * leaf -- in arrival order, and at T shares and T shards it is
     * SEARCHED and, after PASS, RE-ENCODED as cryptoMule's assemble
     * does [cryptoMule assemble.c], with two departures.  An arrival
     * tries only the subsets that touch it, where cryptoMule reads one
     * more part only after a failed search.  And at T + 1 shares, the
     * one count where a good subset's only outside share may be the bad
     * one, the relaxed pass follows the agreed one over the same new
     * subsets, so T good parts beside one bad give the message at that
     * arrival; above T + 1 it runs once over every subset, with every
     * part held or at the position's end -- a relaxed pass at every
     * arrival would make each wrong K a standing candidate against
     * every new shard subset, the product of two enumerations the
     * budget then pays for.  An inconsistent commitment withholds the
     * message, its leaves off the re-encode named beside it.  No
     * message is a report too, each its own word: every subset tried at
     * threshold, or the try budget spent, which has shown nothing
     * either way.  A last pass this seat's memory refuses is owed: the
     * assembly goes with the record as one under threshold does, the
     * pass taken again at every tick, and its report waits on it.
     */
    for (i = 0; i < N; ++i) {
      struct dist *d;
      struct exch *e;
      struct search *s;
      struct comb sc;                   /* shares: the outer search */
      struct comb dc;                   /* shards: the inner, per K */
      const unsigned char *agreed;
      const unsigned char *origHash;
      const unsigned char *sssRoot;
      const unsigned char *rsecRoot;
      unsigned char *shareU[AC_SEATS];             /* the share pool: each [seed][share] */
      const unsigned char *shardP[AC_SEATS];       /* the shard pool */
      unsigned char *sharePtr[AC_SEATS];           /* the subset under trial */
      const unsigned char *shardPtr[AC_SEATS];
      unsigned char *outPtr[AC_SEATS];             /* the held shares outside
                                                    * the subset: agreement */
      unsigned char *dptr[AC_SEATS];
      const unsigned char *rePtr[AC_SEATS];
      unsigned char *pptr[AC_SEATS];
      unsigned char *reSharePtr[AC_SEATS];
      const unsigned char *leafPtr[AC_SEATS];
      unsigned int ssel[AC_SEATS];
      unsigned int sa[AC_SEATS];
      unsigned int sb[AC_SEATS];
      unsigned int dsel[AC_SEATS];
      unsigned int da[AC_SEATS];
      unsigned int db[AC_SEATS];
      unsigned char sharePt[AC_SEATS];             /* each pool share's derived output point */
      unsigned char shareScp[AC_SEATS];
      unsigned char ptSel[AC_SEATS];
      unsigned char outPts[AC_SEATS];
      unsigned char xidx[AC_SEATS];
      unsigned char pool[256];
      unsigned char kkey[KEY_LEN];
      unsigned char *kptr[1];
      unsigned char h[AC_HASH_MAX];
      unsigned char probe;
      unsigned char *outBuf;            /* R x KEY_LEN */
      unsigned char *dbuf;              /* the decoded ciphertext, k x shardLen */
      unsigned char *ptbuf;             /* the ciphertext XOR the hoisted keystream */
      unsigned char *ks;
      unsigned char *parity;
      unsigned char *reShare;
      unsigned char *reLeaf;
      unsigned char *rswork;
      unsigned char *sssw;
      unsigned char *rsecw;
      unsigned char *recovered;
      unsigned char *grown;
      const unsigned char *p;
      unsigned int recCap;
      unsigned int x;
      unsigned int rr;
      unsigned int kk;
      unsigned int m;
      unsigned int q;
      unsigned int no;
      unsigned int agree;
      int whole;                        /* every held share outside the subset on its polynomial */
      unsigned int leaf;
      unsigned int shardLen;
      unsigned int declen;
      unsigned char scp;
      unsigned char kind;
      unsigned char verdict;
      int added;
      int reOk;                         /* after PASS: rePtr holds the canonical codeword */

      x = i;
      if (!I->asmDue[x])
        continue;
      I->asmDue[x] = 0;
      if (x == V->self)
        continue;
      s = &I->srch[x];
      /* a verdict ends the search */
      if (I->verdict[x])
        continue;
      /* X in this seat's subset, its value the ACS's: parts can land
       * first, from faster seats' legs, and nothing acts on them until
       * this seat's COMPLETE */
      if (!I->haveSubset || !BKR94ACS_BIT_TST(I->subset, x))
        continue;
      TESTASSERT(I->hasVal[x]);         /* a member's value, from the subset */
      agreed = VAL(I, x);
      d = &I->dist[x];
      rr = N - 1;
      kk = Threshold;
      m = rr - kk;
      /* what the hash is, from the first sign part held under it: a
       * rotation or a noop is whole there */
      kind = 0;
      for (leaf = 0; leaf < rr; ++leaf) {
        if (leaf == LEAF(x, V->self)) {
          if (!d->sign || memcmp(d->apex, agreed, CommitSz))
            continue;
          kind = d->kind;
        } else {
          e = &EXCH(I, x, leaf);
          if (!e->sign || memcmp(EX_APEX(e), agreed, CommitSz))
            continue;
          kind = e->kind;
        }
        break;
      }
      if (leaf < rr && kind) {
        if (kind == AC_ROTATION)
          I->isRot[x] = 1;
        else
          I->isNoop[x] = 1;
        I->verdict[x] = AC_PASS;
        trace(V, I->num, "%u's %s, at one sign part", x,
              kind == AC_ROTATION ? "rotation" : "noop");
        continue;
      }
      if (!s->triedK) {
        s->kcap = rr;
        if (TESTREFUSE(V, x, s, 1)
         || !(s->shareLeaf = TESTALLOC(V, AC_MEM_ASM, 0, malloc(2 * rr)))
         || !(s->triedK = TESTALLOC(V, AC_MEM_ASM, 1, malloc(s->kcap * (KEY_LEN + kk + 1))))) {
          free(s->shareLeaf);
          s->shareLeaf = 0;
          ++V->c.asmAlloc;              /* this seat's memory, not the
                                         * member's: owed, tried again */
          s->owed = 1;
          continue;
        }
        s->shardLeaf = s->shareLeaf + rr;
        s->cs = s->cd = 0;
        s->kSel = s->triedK + s->kcap * KEY_LEN;
        s->kSearched = s->kSel + s->kcap * kk;
      }
      /* the pool grows by the parts held under the agreed apex since
       * the last search, in arrival order */
      added = 0;
      for (leaf = 0; leaf < rr; ++leaf) {
        const unsigned char *ap;
        int haveShare;
        int haveShard;

        if (leaf == LEAF(x, V->self)) {
          ap = d->apex;
          haveShare = d->sign;
          haveShard = d->held;
        } else {
          e = &EXCH(I, x, leaf);
          ap = EX_APEX(e);
          haveShare = e->sign;
          haveShard = e->held;
        }
        if (!haveShare || memcmp(ap, agreed, CommitSz))
          continue;
        for (q = 0; q < s->cs && s->shareLeaf[q] != leaf; ++q)
          ;
        if (q == s->cs) {
          s->shareLeaf[s->cs++] = leaf;
          added = 1;
        }
        if (!haveShard)
          continue;
        for (q = 0; q < s->cd && s->shardLeaf[q] != leaf; ++q)
          ;
        if (q == s->cd) {
          s->shardLeaf[s->cd++] = leaf;
          added = 1;
        }
      }
      if (added)
        s->partAt = V->legTicks;
      TESTASSERT(!I->verdict[x]);         /* a verdict ends the search, above */
      if (s->cs < kk || s->cd < kk) {
        s->owed = 0;                  /* no search is owed under threshold */
        /* under threshold: the next part tries again.  The position
         * leaving the live window ends nothing here: a part still in
         * flight is received all the same, and the record places it */
        if (s->final) {
          /* kept already where its last pass was owed: the pass, had,
           * found it under threshold, and the record places the rest */
          if (!s->kept)
            trace(V, I->num, "leaving the live window with %u under threshold: %u shares, %u shards; its record places the rest",
                  x, s->cs, s->cd);
          s->kept = 1;
          s->final = 0;
        }
        continue;
      }
      if (!added && !s->final && !s->owed)
        continue;                     /* nothing new to try */
      /* the pool by pool index: each share's unit and derived points,
       * each shard; the header from the first share's holder (every
       * sign part under one apex carries the one header), the shard
       * length from the first shard (the rsecMk root binds it) */
      origHash = sssRoot = rsecRoot = 0;
      shardLen = 0;
      for (q = 0; q < s->cs; ++q) {
        leaf = s->shareLeaf[q];
        if (leaf == LEAF(x, V->self)) {
          shareU[q] = d->unit;
          sharePt[q] = d->ocp;
          shareScp[q] = d->scp;
          if (!q) {
            origHash = d->origHash;
            sssRoot = d->sssRoot;
            rsecRoot = d->rsecRoot;
          }
        } else {
          e = &EXCH(I, x, leaf);
          shareU[q] = e->unit;
          sharePt[q] = e->ocp;
          shareScp[q] = e->scp;
          if (!q) {
            origHash = EX_ORIG(e);
            sssRoot = EX_SSS(e);
            rsecRoot = EX_RSEC(e);
          }
        }
      }
      for (q = 0; q < s->cd; ++q) {
        leaf = s->shardLeaf[q];
        if (leaf == LEAF(x, V->self)) {
          shardP[q] = d->shard;
          if (!q)
            shardLen = d->shardLen;
        } else {
          e = &EXCH(I, x, leaf);
          shardP[q] = EX_SHARD(e);
          if (!q)
            shardLen = e->shardLen;
        }
      }
      recovered = 0;
      recCap = 0;
      outBuf = TESTALLOC(V, AC_MEM_ASM, 2, malloc(rr * KEY_LEN));
      dbuf = TESTALLOC(V, AC_MEM_ASM, 3, malloc(kk * shardLen));
      ptbuf = TESTALLOC(V, AC_MEM_ASM, 4, malloc(kk * shardLen));
      ks = TESTALLOC(V, AC_MEM_ASM, 5, malloc(kk * shardLen));
      parity = TESTALLOC(V, AC_MEM_ASM, 6, malloc((m ? m : 1) * shardLen));
      reShare = TESTALLOC(V, AC_MEM_ASM, 7, malloc(rr * KEY_LEN));
      reLeaf = TESTALLOC(V, AC_MEM_ASM, 8, malloc(rr * MVAL_LEN));
      rswork = TESTALLOC(V, AC_MEM_ASM, 9, malloc(RS_WORK_SIZE(kk)));
      sssw = TESTALLOC(V, AC_MEM_ASM, 10, malloc(sssMkWaSz(CommitH, rr)));
      rsecw = TESTALLOC(V, AC_MEM_ASM, 11, malloc(rsecMkWaSz(CommitH, rr)));
      if (TESTREFUSE(V, x, s, 0) || !outBuf || !dbuf || !ptbuf || !ks || !parity || !reShare || !reLeaf
       || !rswork || !sssw || !rsecw) {
        ++V->c.asmAlloc;                /* this seat's memory, not the
                                         * member's: owed, tried again */
        s->owed = 1;
        goto asmFree;
      }
      s->owed = 0;
      for (j = 0; j < kk; ++j)
        dptr[j] = dbuf + j * shardLen;
      kptr[0] = kkey;

      /* the search over the pool in hand [cryptoMule assemble.c].  Only
       * subsets that touch a part gathered since the last search are
       * new: a subset whose every index is below the pool size then is
       * one already tried */
    search:
      sc.sel = ssel; sc.a = sa; sc.b = sb; sc.h = s->cs; sc.t = kk; sc.begun = 0;
      while (combNext(&sc)) {
        whole = 0;
        for (j = 0; j < kk && ssel[j] < s->csOld; ++j)
          ;
        if (j == kk)
          continue;                     /* tried against an earlier pool */
        if (++s->tries > SEARCH_TRIES)
          goto budget;
        /* one seed across the subset: the geometry the points derive
         * from */
        for (j = 1; j < kk && !memcmp(shareU[ssel[j]], shareU[ssel[0]], SEED_LEN); ++j)
          ;
        if (j < kk)
          continue;
        for (j = 0; j < kk; ++j) {
          sharePtr[j] = shareU[ssel[j]] + SEED_LEN;
          ptSel[j] = sharePt[ssel[j]];
        }
        scp = shareScp[ssel[0]];
        sss(ptSel, &scp, sharePtr, kptr, kk, 1, KEY_LEN);
        /* a candidate when one more held share lies on the polynomial,
         * as cryptoMule orders them.  Every held share outside lying on
         * it is the whole pool one polynomial: every other subset gives
         * this K again, so the shares are done with and the shards are
         * next -- an honest dealer's pool is that, and enumerating it,
         * C(R, T) subsets of one K, would spend the budget before a
         * shard was tried */
        if (s->cs > kk && !s->relaxed) {
          for (no = q = 0; q < s->cs; ++q) {
            for (j = 0; j < kk && ssel[j] != q; ++j)
              ;
            if (j < kk || memcmp(shareU[q], shareU[ssel[0]], SEED_LEN))
              continue;
            outPts[no] = sharePt[q];
            outPtr[no] = outBuf + q * KEY_LEN;
            ++no;
          }
          if (no) {                     /* none of its geometry outside: a
                                         * candidate as the sole subset is */
            sss(ptSel, outPts, sharePtr, outPtr, kk, no, KEY_LEN);
            for (agree = q = 0; q < no; ++q)
              if (!memcmp(outPtr[q], shareU[(outPtr[q] - outBuf) / KEY_LEN] + SEED_LEN, KEY_LEN))
                ++agree;
            if (!agree)
              continue;
            whole = agree == no && no == s->cs - kk;
          }
        }
        for (q = 0; q < s->nK && memcmp(s->triedK + q * KEY_LEN, kkey, KEY_LEN); ++q)
          ;
        if (q < s->nK) {
          if (whole)
            break;
          continue;                     /* this K is a candidate already */
        }
        if (s->nK == s->kcap) {         /* the list grows: the budget ends this, never the list */
          unsigned char *grownK;
          unsigned int cap2;

          cap2 = 2 * s->kcap;
          if (!(grownK = TESTALLOC(V, AC_MEM_ASM, 12, malloc(cap2 * (KEY_LEN + kk + 1))))) {
            ++V->c.asmAlloc;            /* this seat's memory: owed, tried again */
            s->owed = 1;
            goto asmFree;
          }
          memcpy(grownK, s->triedK, s->nK * KEY_LEN);
          memcpy(grownK + cap2 * KEY_LEN, s->kSel, s->nK * kk);
          memcpy(grownK + cap2 * (KEY_LEN + kk), s->kSearched, s->nK);
          wipe(s->triedK, s->nK * KEY_LEN);
          free(s->triedK);
          s->triedK = grownK;
          s->kSel = grownK + cap2 * KEY_LEN;
          s->kSearched = s->kSel + cap2 * kk;
          s->kcap = cap2;
        }
        memcpy(s->triedK + s->nK * KEY_LEN, kkey, KEY_LEN);
        for (j = 0; j < kk; ++j)
          s->kSel[s->nK * kk + j] = ssel[j];
        s->kSearched[s->nK] = 0;
        ++s->nK;
        if (whole)
          break;
      }
      for (q = 0; q < s->nK; ++q) {
        if (s->kSearched[q] == s->cd)
          continue;                     /* no shard gathered since this K was searched under */
        memset(ks, 0, kk * shardLen);
        keystream(S, s->triedK + q * KEY_LEN, origHash, ks, kk * shardLen);
        dc.sel = dsel; dc.a = da; dc.b = db; dc.h = s->cd; dc.t = kk; dc.begun = 0;
        while (combNext(&dc)) {
          for (j = 0; j < kk && dsel[j] < s->kSearched[q]; ++j)
            ;
          if (j == kk)
            continue;                   /* tried under this K against an earlier pool */
          if (++s->tries > SEARCH_TRIES)
            goto budget;
          for (j = 0; j < kk; ++j) {
            shardPtr[j] = shardP[dsel[j]];
            xidx[j] = s->shardLeaf[dsel[j]];
          }
          if (rsecDecode(shardPtr, xidx, dptr, shardLen, kk, m, rswork))
            continue;
          for (j = 0; j < kk * shardLen; ++j)
            ptbuf[j] = dbuf[j] ^ ks[j];
          /* the stream embeds the original length: probe it, size the
           * buffer, decode.  hufDecode answers 0 for an error and for
           * an EMPTY message alike (huf.h), and the hash of nothing is
           * the oracle's own blind spot, so the plaintext tells them
           * apart; a wrong try's garbage stream self-describes any
           * length, so a probe past what the message admits is that try
           * failing */
          declen = hufDecode(&probe, 0, ptbuf, kk * shardLen);
          TESTASSERT(kk * shardLen >= 2);       /* T > 1, a shard a byte or more */
          if (!declen && (ptbuf[0] || ptbuf[1]))
            continue;                   /* a probe of 0 is the empty message only as the
                                         * two-byte stream of nothing, 00 00 (huf.h); the
                                         * padding behind it is the re-encode's to judge */
          if (declen > MsgMax)
            continue;
          if (declen > recCap) {
            /* a new block, its bytes the next decode's: the old, a wrong
             * try's, wiped */
            if (!(grown = TESTALLOC(V, AC_MEM_ASM, 13, malloc(declen)))) {
              ++V->c.asmAlloc;          /* this seat's memory: the subset is owed, not spent */
              s->owed = 1;
              goto asmFree;
            }
            if (recovered) {
              wipe(recovered, recCap);
              free(recovered);
            }
            recovered = grown;
            recCap = declen;
          }
          if (declen) {
            j = hufDecode(recovered, declen, ptbuf, kk * shardLen);
            TESTASSERT(j == declen);    /* olen gates hufDecode's writes, never its count */
          }
          if (TESTCALL(V, AC_MEM_ASM, 14, -1, hashBuf(S, recovered, declen, h))) {
            ++V->c.asmAlloc;            /* this seat's memory: the subset is owed, not spent */
            s->owed = 1;
            goto asmFree;
          }
          if (!memcmp(h, origHash, CommitSz)) {
            memcpy(kkey, s->triedK + q * KEY_LEN, KEY_LEN);
            for (j = 0; j < kk; ++j)
              ssel[j] = s->kSel[q * kk + j];
            goto found;
          }
        }
        s->kSearched[q] = s->cd;
      }
      /* nothing from the agreed pass: the relaxed pass at T + 1 shares
       * now, over the same new subsets, and over every subset once at
       * the end (Assemble, above).  The candidates the T + 1 pass adds
       * stand only by a PASS: finding nothing, it retires them, and the
       * pass at the end tries them again.  Else the next part tries
       * again.  An allocation failure inside a relaxed pass leaves it
       * set, and the retry resumes it */
      if (!s->relaxed && ((s->cs == rr && s->cd == rr) || s->final)) {
        s->relaxed = 1;                 /* the end: every subset, retired candidates among them */
        s->csOld = 0;
        goto search;
      }
      if (!s->relaxed && s->cs == kk + 1) {
        s->relaxed = 1;
        s->nKold = s->nK;
        goto search;
      }
      if (s->relaxed && ((s->cs == rr && s->cd == rr) || s->final))
        goto exhausted;
      if (s->relaxed && s->nK > s->nKold) {
        wipe(s->triedK + s->nKold * KEY_LEN, (s->nK - s->nKold) * KEY_LEN);
        s->nK = s->nKold;
      }
      s->relaxed = 0;
      s->csOld = s->cs;
      goto asmFree;

    foundMem:
      /* this seat's memory refused a root's hash, which is no judgment
       * of the commitment: the message is let go and the search owed,
       * and it finds the same subset again, its K kept and its shards
       * not marked searched */
      ++V->c.asmAlloc;
      s->owed = 1;
      s->inconsistent = 0;
      if (I->msg[x]) {
        wipe(I->msg[x], I->msgLen[x]);
        free(I->msg[x]);
        I->msg[x] = 0;
      }
      I->msgLen[x] = 0;
      goto asmFree;

    exhausted:
      verdict = AC_EXHAUSTED;
      trace(V, I->num, "no subset of %u shares and %u shards reproduces %u's signed hash: every subset tried, %u tries",
            s->cs, s->cd, x, s->tries);
      goto asmDone;

    budget:
      /* the budget spent has shown nothing either way: a report says
       * what it knows, and this is not exhaustion */
      verdict = AC_BUDGET;
      trace(V, I->num, "the try budget spent on %u's %u shares and %u shards: %u tries, no subset shown",
            x, s->cs, s->cd, s->tries);
      goto asmDone;

    found:
      verdict = AC_PASS;
      if (recCap > declen)              /* past the message, a wrong try's bytes */
        wipe(recovered + declen, recCap - declen);
      I->msg[x] = recovered;            /* the message, kept for the report */
      I->msgLen[x] = declen;
      recovered = 0;
      recCap = 0;
      /* DEALER CONSISTENCY after PASS [cryptoMule assemble.c]: both
       * codes re-encoded against the SIGNED commitment, the RS side
       * from the message's own stream, and every held leaf off it named */
      for (j = 0; j < kk; ++j) {
        sharePtr[j] = shareU[ssel[j]] + SEED_LEN;
        ptSel[j] = sharePt[ssel[j]];
      }
      memset(dbuf, 0, kk * shardLen);
      q = hufEncode(dbuf, kk * shardLen, I->msgLen[x] ? I->msg[x] : &probe, I->msgLen[x]);
      TESTASSERT(q);                    /* never 0 (huf.h) */
      if (q > kk * shardLen)
        s->inconsistent = 1;            /* the committed stream is not
                                         * the message's at this length */
      else {
        keystream(S, kkey, origHash, dbuf, kk * shardLen);
        for (j = 0; j < kk; ++j)
          rePtr[j] = dptr[j];
        for (j = 0; j < m; ++j)
          rePtr[kk + j] = pptr[j] = parity + j * shardLen;
      }
      reOk = 0;
      if (!s->inconsistent && !rsecEncode(rePtr, pptr, shardLen, kk, m)) {
        if (!(p = TESTCALL(V, AC_MEM_ASM, 15, 0, rsecMkHash(&RsecPlug, rePtr, shardLen, rr, rsecw))))
          goto foundMem;
        if (memcmp(p, rsecRoot, CommitSz))
          s->inconsistent = 1;
        reOk = 1;                       /* rePtr is the canonical codeword */
      }
      geometry(S, shareU[ssel[0]], N, pool);
      for (j = 0; j < rr; ++j)
        reSharePtr[j] = reShare + j * KEY_LEN;
      sss(ptSel, pool + 1, sharePtr, reSharePtr, kk, rr, KEY_LEN);
      for (j = 0; j < rr; ++j) {
        memcpy(reLeaf + j * MVAL_LEN, shareU[ssel[0]], SEED_LEN);
        memcpy(reLeaf + j * MVAL_LEN + SEED_LEN, reSharePtr[j], KEY_LEN);
        leafPtr[j] = reLeaf + j * MVAL_LEN;
      }
      if (!(p = TESTCALL(V, AC_MEM_ASM, 16, 0, sssMkHash(&SssPlug, pool[0], pool + 1, leafPtr, MVAL_LEN, rr, sssw))))
        goto foundMem;
      if (memcmp(p, sssRoot, CommitSz))
        s->inconsistent = 1;
      trace(V, I->num, "%u's message, %u bytes, at %u tries from %u shares and %u shards; commitment %s",
            x, declen, s->tries, s->cs, s->cd, s->inconsistent ? "INCONSISTENT" : "consistent");

      /* every leaf held, named against the canonical codes: a held
       * shard off the codeword, a held share off the polynomial of the
       * subset the message came from or of another seed (a dealer that
       * dealt more than one polynomial through the key can leave T held
       * shares on each, and which is its own is not the parts' to say) */
      memset(s->badShares, 0, sizeof (s->badShares));
      memset(s->badShards, 0, sizeof (s->badShards));
      if (reOk)
        for (q = 0; q < s->cd; ++q)
          if (memcmp(shardP[q], rePtr[s->shardLeaf[q]], shardLen))
            s->badShards[s->shardLeaf[q] >> 3] |= 1 << (s->shardLeaf[q] & 7);
      for (q = 0; q < s->cs; ++q)
        if (memcmp(shareU[q], shareU[ssel[0]], SEED_LEN)
         || memcmp(shareU[q] + SEED_LEN, reShare + s->shareLeaf[q] * KEY_LEN, KEY_LEN))
          s->badShares[s->shareLeaf[q] >> 3] |= 1 << (s->shareLeaf[q] & 7);
      /* an inconsistent commitment's message is no seat's: which seats
       * reproduce the hash is which leaves reach them, and the leaves
       * one forwards are its own to give or withhold */
      if (s->inconsistent)
        verdict = AC_INCONSISTENT;

    asmDone:
      I->verdict[x] = verdict;
      wipe(s->triedK, s->kcap * KEY_LEN);   /* the K candidates, the real one among them */

    asmFree:
      wipe(kkey, sizeof (kkey));
      wipe(pool, sizeof (pool));
      wipe(sharePt, sizeof (sharePt));  /* the geometry's points, one at a time */
      wipe(shareScp, sizeof (shareScp));
      wipe(ptSel, sizeof (ptSel));
      wipe(outPts, sizeof (outPts));
      wipe(&scp, sizeof (scp));
      if (outBuf)
        wipe(outBuf, rr * KEY_LEN);
      if (reShare)
        wipe(reShare, rr * KEY_LEN);
      if (reLeaf)
        wipe(reLeaf, rr * MVAL_LEN);
      if (sssw)
        wipe(sssw, sssMkWaSz(CommitH, rr));
      if (ptbuf)
        wipe(ptbuf, kk * shardLen);  /* the compressed plaintext */
      if (ks)
        wipe(ks, kk * shardLen);     /* the keystream */
      if (dbuf)
        wipe(dbuf, kk * shardLen);   /* the ciphertext, or the canonical stream unkeyed */
      TESTASSERT(!recovered || recCap);  /* set only with recCap = declen > 0 */
      if (recovered)
        wipe(recovered, recCap);     /* a wrong try's bytes */
      free(outBuf);
      free(dbuf);
      free(ptbuf);
      free(ks);
      free(parity);
      free(reShare);
      free(reLeaf);
      free(rswork);
      free(sssw);
      free(rsecw);
      free(recovered);
    }

    /*
     * The fold, once SUBSET is held: every member's value is the ACS's,
     * and the sign part held under it says the member's kind and
     * context and, for a payload, carries the message hash.  The
     * chain's head, the subset and the members' hashes in subset order
     * hash into the link, the new head, and the positions after this
     * one mask under every pair's key stepped by HKDF(key, link ||
     * 'R'), which the walk from the floor applies at use (keyWalk):
     * nothing is stepped here but the chain.
     */
    if (I->haveSubset && !I->stepped) {
      const unsigned char *fMsg[AC_SEATS];       /* the member's message hash */
      const unsigned char *fSucc[AC_SEATS];      /* a rotation member's successor key */
      unsigned char fRot[AC_SEATS];        /* the member's proposal is a rotation */
      unsigned char fNoop[AC_SEATS];       /* or a noop */
      unsigned char fEnd[AC_SEATS];        /* either carrying the end */
      unsigned char fNext[AC_SEATS];       /* and is signed under its successor */
      unsigned int fOff[AC_SEATS];         /* at this signing offset */

      /* every member's agreed value is a hash; the sign part held under
       * it says what it is, the context that signed it and what the
       * hash is of: a payload's message hash in its signed header, a
       * rotation's successor key */
      memset(fMsg, 0, sizeof (fMsg));
      memset(fSucc, 0, sizeof (fSucc));
      memset(fRot, 0, sizeof (fRot));
      memset(fNoop, 0, sizeof (fNoop));
      memset(fEnd, 0, sizeof (fEnd));
      memset(fNext, 0, sizeof (fNext));
      for (i = 0; i < N; ++i) {
        const unsigned char *ap;
        unsigned int leaf;

        if (!BKR94ACS_BIT_TST(I->subset, i) || i == V->self)
          continue;
        TESTASSERT(I->hasVal[i]);       /* a subset gives its members values */
        ap = VAL(I, i);
        if (I->dist[i].sign && VALMATCH(ap, &I->dist[i])) {
          fRot[i] = I->dist[i].kind == AC_ROTATION;
          fNoop[i] = I->dist[i].kind == AC_NOOP;
          fEnd[i] = I->dist[i].end;
          fNext[i] = I->dist[i].underNext;
          fOff[i] = I->dist[i].off;
          if (!I->dist[i].kind)
            fMsg[i] = I->dist[i].origHash;
          else if (fRot[i])
            fSucc[i] = I->dist[i].succ;
          continue;
        }
        for (leaf = 0; leaf < N - 1; ++leaf)
          if (EXCH(I, i, leaf).sign && VALMATCHX(ap, &EXCH(I, i, leaf)))
            break;
#ifdef AC_TEST
          else if (V->test && EXCH(I, i, leaf).sign)
            ++V->test->searchOther[0];
#endif
        if (leaf == N - 1)
          break;
        fRot[i] = EXCH(I, i, leaf).kind == AC_ROTATION;
        fNoop[i] = EXCH(I, i, leaf).kind == AC_NOOP;
        fEnd[i] = EXCH(I, i, leaf).end;
        fNext[i] = EXCH(I, i, leaf).underNext;
        fOff[i] = EXCH(I, i, leaf).off;
        if (!EXCH(I, i, leaf).kind)
          fMsg[i] = EX_ORIG(&EXCH(I, i, leaf));
        else if (fRot[i])
          fSucc[i] = EX_SUCC(&EXCH(I, i, leaf));
      }
      if (i == N) {
        void *h;

        /*
         * The book moves here, at the agreement, so at the same
         * instance at every seat.  A member signed under its successor
         * has switched: it is PROMOTED, the successor its key and a new
         * record begun.  A member whose proposal is a rotation has its
         * successor, from the held sign part, INSTALLED beside its key.
         * This seat's own rotation, a member, is agreed and let go;
         * left out, it is kept to be presented again.
         */
        for (i = 0; i < N; ++i) {
          if (!BKR94ACS_BIT_TST(I->subset, i))
            continue;
          if (i == V->self) {
            fRot[i] = I->own->kind == AC_ROTATION;
            fNoop[i] = I->own->kind == AC_NOOP;
            fEnd[i] = I->own->end;
            fNext[i] = I->own->underNext;
            fOff[i] = I->own->off;
            fSucc[i] = I->own->succ;
          }
          /* the signer's offset high water is raised here, on SUBSET
           * inclusion, and nowhere else [cryptoMule offsetgate.c, at
           * receive].  Above it raises it; at or below it, the member's
           * part passed the arrival gate against this same high water,
           * so it is the value presented again.  Either way the
           * position it was last confirmed at is this one. */
          {
            unsigned int gen;

            gen = I->gen[i] + fNext[i];
            if (!V->hwSet[i] || gen > V->hwGen[i] || (gen == V->hwGen[i] && fOff[i] > V->hwOff[i])) {
              V->hwSet[i] = 1;
              V->hwGen[i] = gen;
              V->hwOff[i] = fOff[i];
              memcpy(HWAPEX(V, i), i == V->self ? I->own->apex : VAL(I, i), CommitSz);
            }
            V->hwPos[i] = I->num;
          }
          if (i == V->self && V->pend == I->own) {
            ownDrop(S, V->pend);
            V->pend = 0;
          }
          if (fNext[i]) {
            memcpy(PUB(V, i), ROOTNEXT(I, i), SignSz);
            V->hasNext[i] = 0;
            ++V->promoted[i];
            ++I->promo;
            I->promoted[i] = 1;
            trace(V, I->num, "promoted %u to its successor %02x%02x..", i,
                  PUB(V, i)[0], PUB(V, i)[1]);
          }
          if (fRot[i]) {
            memcpy(PUBNEXT(V, i), fSucc[i], SignSz);
            V->hasNext[i] = 1;
            ++I->rot;
          }
          if (fNoop[i])
            ++I->noop;
        }
        /* a payload, agreed, is let go; left out, it is kept, and
         * presented again only where the caller, asked, gives the same
         * bytes: what follows it is the caller's, at this chain report.
         * A noop left out is let go: its agreement would install
         * nothing and fold nothing, a position launched for it alone
         * costing every seat N agreements for nothing; the slot it
         * spent stays spent */
        if (I->own->kind == AC_PAYLOAD) {
          if (BKR94ACS_BIT_TST(I->subset, V->self)) {
            if (V->cache == I->own) {
              ownDrop(S, V->cache);
              V->cache = 0;
            }
          } else if (V->cache != I->own) {
            ownDrop(S, V->cache);
            V->cache = I->own;
            ++V->cache->ref;
            trace(V, I->num, "the payload left out is kept: the caller's same bytes present it again");
          }
        } else if (I->own->kind == AC_NOOP && !BKR94ACS_BIT_TST(I->subset, V->self))
          trace(V, I->num, "the noop left out is let go");
        /*
         * The link: the head, the subset, and every member's hash as
         * the chain's report carries it, in subset order -- the subset,
         * since two members may say the same bytes and the link commits
         * who said them; a payload's MESSAGE hash, which the
         * application that gave the message, and the one it is
         * delivered to, can compute, where the apex is what is signed
         * and agreed and its signed header carries the message hash it
         * commits; a rotation's or a noop's value.  Every fold mints a
         * link, since the link is the next position's name and no two
         * positions may share one; the book is where identity advances,
         * and the mask keys step on every link.
         */
        h = V->hCtx;
        Commit->init(h);
        Commit->update(h, V->chain, CommitSz);
        Commit->update(h, I->subset, BITS(N));
        for (i = 0; i < N; ++i) {
          if (!BKR94ACS_BIT_TST(I->subset, i))
            continue;
          if (i == V->self)
            Commit->update(h, I->own->kind ? I->own->apex : I->own->origHash, CommitSz);
          else
            Commit->update(h, fRot[i] || fNoop[i] ? VAL(I, i) : fMsg[i], CommitSz);
        }
        Commit->final(h, V->chain);
        trace(V, I->num, "folded: link %02x%02x.., the next position's name, the positions after it mask one step on",
              V->chain[0], V->chain[1]);
        memcpy(I->link, V->chain, CommitSz);
        I->stepped = 1;
        I->foldTick = V->ticks;
        ++V->folded;
        /* folded on T descriptions, so this seat was behind; and where T
         * distinct seats' descriptions are held under one name it has not
         * minted, one of them a correct seat's, a position past this one
         * is folded elsewhere.  The same rows again launch nothing, so
         * the fold does: fewer than T, which t faulty seats can have held
         * here for good, do not.  At the head T are held only of a let-go
         * position, played back by the network: a position a return.  A
         * live position's rows may wait their turn here still: not those */
        if (I->recovered) {
          struct tnod *hn;
          unsigned int c;
          unsigned int lv;

          kn.k0 = 0;
          memset(kb, 0, CommitSz);
          kn.key = kb;
          kn.seq = 0;
          for (c = 0; c < Threshold && (hn = tLow(&V->ahDesc, &kn)); kn.seq = ~0UL) {
            const unsigned char *at;

            at = AHEAD_NAME((struct ahead *)hn->own);
            kn.k0 = at[0];
            kn.key = at + 1;
            for (lv = 0; lv < V->nLive && memcmp(V->live[lv]->prev, at, CommitSz); ++lv)
              ;
            if (lv == V->nLive)
              DESC_SEATS(V, c, hn, kn);
          }
          if (c >= Threshold)
            V->aheadNew = 1;
        }
        /*
         * The end: the first fold whose subset holds more than t
         * members carrying it, counted in this one subset.  t faulty
         * seats cannot reach the count, so a correct seat's caller
         * asked for it; and every correct seat that folds this position
         * reads the same subset and the same sign parts, so the chain
         * ends here at every one of them, or at none.  Nothing launches
         * after it; the link just minted is the final hash
         */
        for (j = 0, i = 0; i < N; ++i)
          j += BKR94ACS_BIT_TST(I->subset, i) && fEnd[i];
        if (j > MaxByz) {
          I->last = 1;
          V->lastLink = I->num;
          trace(V, I->num, "the chain's end: %u members carry it, more than t; the final hash %02x%02x..",
                j, V->chain[0], V->chain[1]);
        }
      }
    }

    /*
     * The reports, as the messages flow.  The chain's, once, at the
     * fold, which is ACS COMPLETE: the chain hash before this instance,
     * the subset, every member's hash -- a payload's message hash from
     * the sign part held under its agreed value, a rotation's or a
     * noop's the value itself -- and the chain hash after it.  The
     * messages', one per member, at that member's verdict here -- the
     * message at its PASS, judged over every leaf held by then, or why
     * none -- or, where this seat's memory refused the search, with
     * none at the position's end; never held for the others, since some
     * come only by recovery.  Each is a call to the caller's chain or
     * message, made as it is built.
     */
    /* an unfolded position reports nothing, a subset held or not: it is
     * reported when it is folded here.  Unfolded it stays live until it
     * is, or retention takes it */
    if (!I->reported0 && I->stepped) {
      struct acChain rc;

      memset(RT_HASH(V), 0, RT_SZ(V));
      rc.prev = I->prev;
      rc.next = I->link;
      rc.subset = I->subset;
      rc.hash = RT_HASH(V);
      rc.successor = RT_SUCC(V);
      rc.kind = RT_KIND(V);
      rc.ending = RT_END(V);
      rc.end = I->last;
      rc.promoted = I->promoted;
      rc.entered = I->entered;
      rc.round = I->round;
      rc.position = I->num;
      rc.members = I->subsetCnt;
      rc.launchTick = I->launchTick;
      rc.subsetTick = I->subsetTick;
      rc.tick = V->ticks;
      rc.ceiling = I->ceiling;
      for (j = 0; j < N; ++j) {
        const unsigned char *ap;
        const unsigned char *mh;
        const unsigned char *sc;
        unsigned int leaf;
        unsigned char mk;

        if (!BKR94ACS_BIT_TST(I->subset, j))
          continue;
        /* the fold held a sign part under every member's value */
        sc = 0;
        if (j == V->self) {
          mk = I->own->kind;
          mh = mk ? I->own->apex : I->own->origHash;
          sc = I->own->succ;
          RT_END(V)[j] = I->own->end;
        } else {
          ap = VAL(I, j);
          if (I->dist[j].sign && VALMATCH(ap, &I->dist[j])) {
            mk = I->dist[j].kind;
            mh = mk ? ap : I->dist[j].origHash;
            sc = I->dist[j].succ;
            RT_END(V)[j] = I->dist[j].end;
          } else {
            for (leaf = 0; leaf < N - 1 && !(EXCH(I, j, leaf).sign && VALMATCHX(ap, &EXCH(I, j, leaf))); ++leaf)
#ifdef AC_TEST
              if (V->test && EXCH(I, j, leaf).sign)
                ++V->test->searchOther[1];
#else
              ;
#endif
            TESTASSERT(leaf < N - 1);       /* the search found a sign part under the value */
            mk = EXCH(I, j, leaf).kind;
            mh = mk ? ap : EX_ORIG(&EXCH(I, j, leaf));
            sc = EX_SUCC(&EXCH(I, j, leaf));
            RT_END(V)[j] = EXCH(I, j, leaf).end;
          }
        }
        RT_KIND(V)[j] = mk;
        memcpy(RT_HASH(V) + j * CommitSz, mh, CommitSz);
        if (mk == AC_ROTATION)
          memcpy(RT_SUCC(V) + j * SignSz, sc, SignSz);
      }
      I->reported0 = 1;
      trace(V, I->num, "report: the chain's, the subset's hashes and the link");
      V->cb->chain(V->cb->ctx, &rc);
    }
    if (I->haveSubset)
      for (i = 0; i < N; ++i) {
        struct acMessage rm;
        struct search *s;
        const unsigned char *ap;
        unsigned int leaf;
        unsigned int k;

        s = &I->srch[i];
        /* at X's verdict */
        if (!BKR94ACS_BIT_TST(I->subset, i) || i == V->self || s->reported || !I->verdict[i])
          continue;
        memset(RT_BITS(V, 0), 0, 4 * BITS(N));
        rm.prev = I->prev;
        rm.hash = 0;
        rm.kind = 0;
        TESTASSERT(I->hasVal[i]);       /* a verdict is had only past hasVal */
        ap = VAL(I, i);
        if (I->dist[i].sign && VALMATCH(ap, &I->dist[i])) {
          rm.kind = I->dist[i].kind;
          rm.hash = rm.kind ? ap : I->dist[i].origHash;
        } else {
          for (leaf = 0; leaf < N - 1; ++leaf)
            if (EXCH(I, i, leaf).sign && VALMATCHX(ap, &EXCH(I, i, leaf)))
              break;
#ifdef AC_TEST
            else if (V->test && EXCH(I, i, leaf).sign)
              ++V->test->searchOther[1];
#endif
          /* a verdict is had on a part under the value, never let go;
           * by Bracha's Theorem 1, so the read stays guarded past t */
          TESTASSERT(leaf < N - 1);
          if (leaf < N - 1) {
            rm.kind = EXCH(I, i, leaf).kind;
            rm.hash = rm.kind ? ap : EX_ORIG(&EXCH(I, i, leaf));
          }
        }
        rm.msg = I->verdict[i] == AC_PASS ? I->msg[i] : 0;
        rm.len = I->verdict[i] == AC_PASS ? I->msgLen[i] : 0;
        rm.heldShares = RT_BITS(V, 0);
        rm.heldShards = RT_BITS(V, 1);
        rm.badShares = RT_BITS(V, 2);
        rm.badShards = RT_BITS(V, 3);
        /* the leaves by the seat each was dealt to */
        for (k = 0; k < s->cs; ++k) {
          leaf = s->shareLeaf[k] < i ? s->shareLeaf[k] : s->shareLeaf[k] + 1;
          RT_BITS(V, 0)[leaf >> 3] |= 1 << (leaf & 7);
          if (BKR94ACS_BIT_TST(s->badShares, s->shareLeaf[k]))
            RT_BITS(V, 2)[leaf >> 3] |= 1 << (leaf & 7);
        }
        for (k = 0; k < s->cd; ++k) {
          leaf = s->shardLeaf[k] < i ? s->shardLeaf[k] : s->shardLeaf[k] + 1;
          RT_BITS(V, 1)[leaf >> 3] |= 1 << (leaf & 7);
          if (BKR94ACS_BIT_TST(s->badShards, s->shardLeaf[k]))
            RT_BITS(V, 3)[leaf >> 3] |= 1 << (leaf & 7);
        }
        rm.position = I->num;
        rm.tick = V->ticks;
        rm.tries = s->tries;
        rm.member = i;
        rm.verdict = I->verdict[i];
        s->reported = 1;
        /* of the members a record kept: one marked and still live, its
         * position's leaving refused by this seat's memory, is not one */
        if (s->kept && wi >= V->nLive && I->verdict[i] == AC_PASS)
          ++V->c.keptPassed;
        trace(V, I->num, "report: %u's %s", i, verdictName(I->verdict[i]));
        V->cb->message(V->cb->ctx, &rm);
        if (I->msg[i]) {
          wipe(I->msg[i], I->msgLen[i]);
          free(I->msg[i]);
          I->msg[i] = 0;
          I->msgLen[i] = 0;
        }
      }
    }

    /* a record whose instance placed a part of this seat's distribution
     * the record lacks, or a shard it lacks: a newer copy
     * of the record with it, at the head, so the ring alone holds what
     * a recover sends.  The member entries are in seat order; the copy
     * takes the assembly's where it holds more, the record's elsewhere */
    for (wi = 0; wi < V->nKept; ++wi) {
      I = V->kept[wi];
      if (!I->recDue)
        continue;
      I->recDue = 0;
      TESTASSERT(I->rx);                /* due only under its record: cleared where it is let go */
      recMemb = 0;
      {
        const unsigned char *o;
        const unsigned char *mp;
        unsigned int m;
        unsigned int osz;

        o = V->rec + I->rx->off;
        recLen = GET32(o + REC_LEN);
        for (mp = o + REC_HDR, m = GET16(o + REC_MEMB), i = 0; i < N; ++i) {
          osz = m && mp[RM_SEAT] == i ? RM_HDR + SigLen + RM_BODY(mp[RM_KIND], i == V->self, GET32(mp + RM_SHLEN)) : 0;
          TESTASSERT(I->dist[i].kind || !I->dist[i].held || I->dist[i].shardLen);  /* a payload held has its shard */
          TESTASSERT(!BKR94ACS_BIT_TST(I->subset, i) || I->hasVal[i]);  /* a member's value, from the subset */
          if (i != V->self && BKR94ACS_BIT_TST(I->subset, i) && I->dist[i].sign
           && VALMATCH(VAL(I, i), &I->dist[i])
           && (!osz || (!I->dist[i].kind && I->dist[i].held && !GET32(mp + RM_SHLEN)))) {
            recLen += RM_HDR + SigLen + RM_BODY(I->dist[i].kind, 0, I->dist[i].held ? I->dist[i].shardLen : 0) - osz;
            ++recMemb;
          }
          if (osz) {
            mp += osz;
            --m;
          }
        }
      }
      if (!recMemb)
        continue;
      /* a copy whose room would let its own first go saves nothing: the
       * position would be forgotten with the part.  The room is walked
       * as recRoom makes it, nothing moved; reaching the first, the
       * part stays in the kept assembly alone and the record as it is,
       * so a seat held on this position keeps it until its members end */
      {
        unsigned long h;
        unsigned long t;
        unsigned long need;
        int own;

        for (h = V->recHead, t = V->recTail, own = 0;; h = 0) {
          need = h + recLen <= Retention ? recLen : Retention - h;
          while (t >= h && t < h + need) {
            if (t == I->rx->anchor) {
              own = 1;
              break;
            }
            TESTASSERT(GET32(V->rec + t + REC_LEN));  /* a record, never the wrap's zero */
            t += GET32(V->rec + t + REC_LEN);
            if (t > Retention - REC_HDR || !GET32(V->rec + t + REC_LEN)) {
#ifdef AC_TEST
              if (V->test && !V->c.recCopy && !V->c.recCopyNoRoom && (t < h + need || h + recLen > Retention))
                ++V->test->walkWrap;
              /* and any copy's step past the retention's end */
              if (V->test && t > Retention - REC_HDR)
                ++V->test->walkEnd;
#endif
              t = 0;
            }
          }
          if (own || h + recLen <= Retention)
            break;
        }
        if (own) {
          ++V->c.recCopyNoRoom;
          V->c.recUnits += recMemb;
          trace(V, I->num, "a part of its distribution past its record: no copy, its room would let the record go");
          continue;
        }
      }
      recSite = 1;
      goto recRoom;
recCopyRoomDone:
      TESTASSERT(I->rx);
      {
        const unsigned char *o;
        const unsigned char *mp;
        const struct dist *d;
        unsigned char *w;
        unsigned char *wp;
        unsigned int m;
        unsigned int nm;
        unsigned int osz;

        o = V->rec + I->rx->off;
        w = V->rec + V->recHead;
        memcpy(w, o, REC_HDR);
        PUT32(w + REC_LEN, recLen);
        w[REC_COPY] = 1;
        for (wp = w + REC_HDR, nm = 0, mp = o + REC_HDR, m = GET16(o + REC_MEMB), i = 0; i < N; ++i) {
          d = &I->dist[i];
          osz = m && mp[RM_SEAT] == i ? RM_HDR + SigLen + RM_BODY(mp[RM_KIND], i == V->self, GET32(mp + RM_SHLEN)) : 0;
          TESTASSERT(I->dist[i].kind || !I->dist[i].held || I->dist[i].shardLen);  /* a payload held has its shard */
          TESTASSERT(!BKR94ACS_BIT_TST(I->subset, i) || I->hasVal[i]);  /* a member's value, from the subset */
          if (i != V->self && BKR94ACS_BIT_TST(I->subset, i) && I->dist[i].sign
           && VALMATCH(VAL(I, i), &I->dist[i])
           && (!osz || (!I->dist[i].kind && I->dist[i].held && !GET32(mp + RM_SHLEN)))) {
            wp[RM_SEAT] = i;
            wp[RM_KIND] = d->kind | (d->end ? RM_END : 0);
            wp[RM_NEXT] = d->underNext;
            PUT32(wp + RM_SHLEN, d->held ? d->shardLen : 0);
            memcpy(wp + RM_APEX, d->apex, CommitSz);
            memcpy(wp + RM_APEX + CommitSz, d->origHash, CommitSz);
            memcpy(wp + RM_APEX + 2 * CommitSz, d->sssRoot, CommitSz);
            memcpy(wp + RM_APEX + 3 * CommitSz, d->rsecRoot, CommitSz);
            memcpy(wp + RM_APEX + 4 * CommitSz, d->succ, SignSz);
            wp += RM_HDR;
            memcpy(wp, d->sig, SigLen);
            wp += SigLen;
            if (!d->kind) {
              memcpy(wp, d->unit, MVAL_LEN);
              wp += MVAL_LEN;
              memcpy(wp, d->sssProof, PfSz);
              wp += PfSz;
              memcpy(wp, d->rsecProof, PfSz);
              wp += PfSz;
              if (d->held) {
                memcpy(wp, d->shard, d->shardLen);
                wp += d->shardLen;
              }
            }
            ++nm;
          } else if (osz) {
            memcpy(wp, mp, osz);
            wp += osz;
            ++nm;
          }
          if (osz) {
            mp += osz;
            --m;
          }
        }
        PUT16(w + REC_MEMB, nm);
        trace(V, I->num, "a part of its distribution past its record: a newer copy at the head, %lu bytes", recLen);
        tDel(&V->recName, &I->rx->byName);
        I->rx->off = V->recHead;
        I->rx->byName.key = w + REC_NAME + 1;
        tIns(&V->recName, &I->rx->byName);
        V->recHead += recLen;
        ++V->recCount;
        ++V->c.recCopy;
        V->c.recUnits += recMemb;
        V->c.retained = V->recCount;
        if ((V->c.retainedBytes += recLen) > V->c.retainedMost)
          V->c.retainedMost = V->c.retainedBytes;
      }
    }

    /* a link's machines a record holds, every member reported and every
     * recover leg at its abandon count: let go, the record stays, and a
     * row naming it starts recover legs again; the record let go, every
     * member reported: let go, its legs wherever they are */
    for (wi = 0; wi < V->nKept;) {
      I = V->kept[wi];
      /* a member its record's assembly holds at threshold with no verdict,
       * and an abandon past the last part that added anything: the last
       * pass the position leaving would have given it, for a seat whose
       * launch waits on its report, and a part no faulty dealer dealt never
       * comes.  A copy of a part adds nothing, so none holds this off.  The
       * parts still to come come on the other seats' legs, the exchange
       * legs' at their own cadence the slowest, so the abandon is of
       * their sweeps, in leg ticks */
      for (i = 0; i < N; ++i)
        if (I->srch[i].kept && !I->srch[i].final && !I->srch[i].owed && !I->verdict[i]
         && I->srch[i].cs >= Threshold && I->srch[i].cd >= Threshold
         && V->legTicks - I->srch[i].partAt >= Abandon) {
          I->srch[i].final = 1;
          I->asmDue[i] = 1;
          LOOK(V, I);
          trace(V, I->num, "an abandon past %u's last part, at threshold: the search's last pass over what is held", i);
        }
      for (i = 0; i < N; ++i)
        if (BKR94ACS_BIT_TST(I->subset, i) && i != V->self && !I->srch[i].reported)
          break;
      if (i < N || (!I->gone && (I->legGone < I->legCnt || (I->lateAt && V->ticks - I->lateAt < Abandon)))
       || V->swPhase != SW_IDLE
       || (V->eActive && V->eI == I) || (V->held && V->heldI == I)) {
#ifdef AC_TEST
        /* -O H: one the send in hand alone keeps */
        if (V->test && i == N && V->swPhase == SW_IDLE
         && (I->gone || (I->legGone >= I->legCnt && !(I->lateAt && V->ticks - I->lateAt < Abandon))))
          ++V->test->keptInHand;
#endif
        ++wi;
        continue;
      }
      if (I->rx) {
        I->rx->kept = 0;
        /* what its machines heard goes with the record: j's word that it
         * is owed nothing; and that j's recover legs were answered, so
         * what comes under them again opens nothing here, where a lost
         * answer costs j its re-sends as toward a seat gone */
        for (j = 0; j < N; ++j) {
          if (j == V->self)
            continue;
          if (recHeard(V, I, j)) {
#ifdef AC_TEST
            /* -o's release: this seat's first record of the word */
            if (V->test && !(I->rx->done[j >> 3] >> (j & 7) & 1))
              trace(V, I->num, "%u owed nothing, held with the record: its word", j);
#endif
            I->rx->done[j >> 3] |= 1 << (j & 7);
          }
          for (i = 0; i < N && !RIN(I, i, j).f; ++i)
            ;
          if (i < N)
            I->rx->done[BITS(N) + (j >> 3)] |= 1 << (j & 7);
        }
      }
      trace(V, I->num, "its record's machines let go: every member reported%s", I->gone ? ", the record let go" : I->legCnt ? ", every recover leg at its count" : "");
      instFree(S, I);
      V->kept[wi] = V->kept[--V->nKept];
    }

    /*
     * The next instance, once the newest has folded here and there is a
     * reason to launch it: this seat has a proposal to make -- a
     * rotation the last subset left out, presented again, the caller's
     * word that it has a message, or its end, called -- or another
     * seat's rows for a position past this one are held, under the name
     * the fold just minted or under one this seat has not minted yet,
     * held or not, which is that seat's word that the position after
     * this one exists [Bracha87 Section 3: a message of a later round,
     * stored till that round]; this seat's input to it is then what its
     * caller gives when asked, its noop where it has nothing.  A row
     * under a name not yet minted is a reason once, at its arrival: a
     * seat re-sending the same rows, one gone past the retention among
     * them, launches nothing more, where a seat ahead sends rows under
     * new names as it goes; and T seats' descriptions held under one
     * such name are a reason again at a DISCOVER's fold and when one of
     * them is said again.  A position is every seat's agreement on
     * every seat's input, and an idle chain launches nothing; nothing
     * launches after the chain's last link.  The oldest leaves the live window between passes, once every
     * member there without a verdict has had the search's last pass over
     * what is held and every member's report is out but those under
     * threshold or with that pass owed, and nothing in hand names it:
     * its record goes to the retention, with the assembly of such a
     * member, the current step moves over the link it minted, and it is
     * let go.  Nothing else lets a position go.
     */
    /* the oldest link leaves once it has folded here and every machine
     * of it has abandoned, each at its count of its own class's sweeps:
     * the ACS seat's at the tick, an exchange leg's at the legs'
     * cadence, so a link lives an abandon of leg ticks past its SUBSET
     * here: its record to the ring */
    if (V->nLive && V->live[0]->stepped && V->live[0]->acsAbandoned
     && V->live[0]->legGone == V->live[0]->legCnt) {
      struct inst *in;

      in = V->live[0];
      TESTASSERT(in->haveSubset);         /* folded: its subset held */
      if (!in->ending) {
        in->ending = 1;
        for (i = 0; i < N; ++i)
          if (BKR94ACS_BIT_TST(in->subset, i) && i != V->self && !in->verdict[i]) {
            in->srch[i].final = 1;
            in->asmDue[i] = 1;
            LOOK(V, in);
          }
        trace(V, in->num, "every machine abandoned: the search's last pass over what is held");
      } else if (!lMem && V->swPhase == SW_IDLE && !(V->eActive && V->eI == in) && !(V->held && V->heldI == in)) {
        for (i = 0; i < N; ++i)
          if (BKR94ACS_BIT_TST(in->subset, i) && i != V->self && !in->srch[i].reported && !in->srch[i].kept) {
            /* the last pass this seat's memory refused, the one way a
             * member is unreported here (each pass assembles, then
             * reports, before this, and the last pass ran since the
             * first visit): owed, and the assembly goes with the
             * record, the pass taken again at every tick; its report
             * waits on it, and the launch with it */
            TESTASSERT(in->srch[i].owed && !in->verdict[i]);
            in->srch[i].kept = 1;
            trace(V, in->num, "leaving the live window with %u's last pass owed, this seat's memory; its record keeps the assembly", i);
          }
        {
          unsigned long len;
          unsigned char *r;
          unsigned char *mp;
          unsigned int memb;

          /* the record's length: the header, which carries the subset
           * and every value this seat accepted, and a member for every
           * unit held under the agreed value of the subset's members.
           * The agreements' own rows are not kept: what they decided is
           * the subset, which this seat's legs describe, and a position
           * is never agreed again.  An ECHO is re-sent under the value
           * this seat accepted; where this seat echoed another value --
           * a two-faced dealer's, accepted on the others' readies --
           * the ECHO is not re-sent, since a re-send is the same bytes */
          len = REC_HDR;
          memb = 0;
          for (i = 0; i < N; ++i) {
            if (!BKR94ACS_BIT_TST(in->subset, i))
              continue;
            if (i == V->self) {
              TESTASSERT(in->own);          /* a live instance's, from its launch (proposed) */
              len += RM_HDR + SigLen + RM_BODY(in->own->kind, 1, in->own->shardLen);
            } else {
              TESTASSERT(in->hasVal[i]);  /* a member's value, from the subset */
              if (!in->dist[i].sign || !VALMATCH(VAL(in, i), &in->dist[i]))
                continue;
              len += RM_HDR + SigLen + RM_BODY(in->dist[i].kind, 0, in->dist[i].held ? in->dist[i].shardLen : 0);
            }
            ++memb;
          }
          /* its entry in the tree by name, for the rows that name it,
           * and with a member kept the kept assembly's place (below),
           * before anything moves: a record no row could find is one
           * whose machines could never start again, so this seat's
           * memory refusing either leaves the position in the window,
           * nothing changed, for the next call to try again, as a held
           * row refused is one its sender's sweep brings again */
          for (i = 0; i < N; ++i)
            if (BKR94ACS_BIT_TST(in->subset, i) && i != V->self && in->srch[i].kept && !in->srch[i].reported)
              break;
          rx = 0;
          keptI = 0;
          keptTab = 0;
          if (i < N && V->nKept == V->keptCap) {
            struct inst **grown;

            if (!(grown = TESTALLOC(V, AC_MEM_OWN, 1, realloc(V->kept, (V->keptCap ? 2 * V->keptCap : KEPT_FIRST(V)) * sizeof (*grown))))) {
              ++V->c.ownMem;
              lMem = 1;
              goto leaveMem;
            }
            V->kept = grown;
#ifdef AC_TEST
            /* -O k:n: a growth past the first room, here at a leaving */
            if (V->test && V->keptCap) {
              ++V->test->keptGrown;
              ++V->test->keptGrownLeave;
            }
#endif
            V->keptCap = V->keptCap ? 2 * V->keptCap : KEPT_FIRST(V);
          }
          if (!(rx = TESTALLOC(V, AC_MEM_OWN, 2, calloc(1, sizeof (*rx) + 3 * BITS(N))))
           || (i < N && (!(keptI = TESTALLOC(V, AC_MEM_OWN, 3, malloc(sizeof (*keptI)))) || !(keptTab = TESTALLOC(V, AC_MEM_OWN, 4, calloc(1, INST_TAB_SZ)))))) {
            free(rx);
            free(keptI);
            rx = 0;
            keptI = 0;
            ++V->c.ownMem;
            lMem = 1;
            goto leaveMem;
          }
          trace(V, in->num, "leaves the live window: its record to the retention, %lu bytes, %u units", len, memb);
          /* room at the head, the oldest records in the way let go
           * (recRoom); back here this block's own locals are gone */
          recLen = len;
          recMemb = memb;
          recSite = 0;
#ifdef AC_TEST
          /* -M :start: the first record at the offset set, the
           * retention wrapping after it (below) */
          if (V->test && V->test->ringStart && !V->recCount) {
            if (V->test->ringStart + recLen <= Retention) {
              V->recHead = V->test->ringStart;
              ++V->test->ringPlaced;
            } else
              V->test->ringStart = 0;
          }
          /* -M :ek: the first record ending k bytes short of the end */
          if (V->test && V->test->ringEnd && !V->recCount) {
            if (recLen + V->test->ringEnd - 1 <= Retention) {
              V->recHead = Retention - recLen - (V->test->ringEnd - 1);
              ++V->test->ringPlaced;
            }
            V->test->ringEnd = 0;
          }
#endif
          goto recRoom;
recRoomDone:
          in = V->live[0];
          len = recLen;
          memb = recMemb;
          r = V->rec + V->recHead;
          PUT32(r + REC_LEN, len);
          PUT32(r + REC_NUM, in->num);
          memcpy(r + REC_NAME, in->prev, CommitSz);
          memcpy(r + REC_LINK, in->link, CommitSz);
          PUT16(r + REC_MEMB, memb);
          memcpy(r + REC_SUBSET, in->subset, BITS(N));
          memset(r + REC_HASN, 0, BITS(N));
          r[REC_COPY] = 0;
          for (i = 0; i < N; ++i) {
            PUT32(r + REC_GEN + 4 * i, in->gen[i]);
            memcpy(r + REC_ROOT + i * SignSz, ROOT(in, i), SignSz);
            memcpy(r + REC_ROOTN + i * SignSz, ROOTNEXT(in, i), SignSz);
            if (in->hasNext[i])
              r[REC_HASN + (i >> 3)] |= 1 << (i & 7);
          }
          memset(r + REC_HASVAL, 0, BITS(N));
          for (i = 0; i < N; ++i) {
            /* the value this seat accepted for each agreement, which
             * its round 0 rows carry: its own is its proposal's */
            if (i != V->self && !in->hasVal[i])
              continue;
            r[REC_HASVAL + (i >> 3)] |= 1 << (i & 7);
            memcpy(r + REC_VALS + i * CommitSz, i == V->self ? in->own->apex : VAL(in, i), CommitSz);
          }
          mp = r + REC_HDR;
          for (i = 0; i < N; ++i) {
            const struct own *o;
            const struct dist *d;

            if (!BKR94ACS_BIT_TST(in->subset, i))
              continue;
            o = 0;
            d = 0;
            TESTASSERT(i == V->self || in->hasVal[i]);  /* a member's value, from the subset */
            if (i == V->self)
              o = in->own;
            else if (!(d = &in->dist[i])->sign || !VALMATCH(VAL(in, i), d))
              continue;
            mp[RM_SEAT] = i;
            mp[RM_KIND] = (o ? o->kind : d->kind) | ((o ? o->end : d->end) ? RM_END : 0);
            mp[RM_NEXT] = o ? o->underNext : d->underNext;
            PUT32(mp + RM_SHLEN, o ? o->shardLen : d->held ? d->shardLen : 0);
            memcpy(mp + RM_APEX, o ? o->apex : d->apex, CommitSz);
            memcpy(mp + RM_APEX + CommitSz, o ? o->origHash : d->origHash, CommitSz);
            memcpy(mp + RM_APEX + 2 * CommitSz, o ? o->sssRoot : d->sssRoot, CommitSz);
            memcpy(mp + RM_APEX + 3 * CommitSz, o ? o->rsecRoot : d->rsecRoot, CommitSz);
            memcpy(mp + RM_APEX + 4 * CommitSz, o ? o->succ : d->succ, SignSz);
            mp += RM_HDR;
            memcpy(mp, o ? o->sig : d->sig, SigLen);
            mp += SigLen;
            if (o ? o->kind : d->kind)
              continue;                   /* a rotation or a noop: whole at its signature */
            if (o) {
              memcpy(mp, o->tab, RM_LEAVES);
              mp += RM_LEAVES;
              memcpy(mp, o->shards, (N - 1) * o->shardLen);
              mp += (N - 1) * o->shardLen;
            } else {
              memcpy(mp, d->unit, MVAL_LEN);
              mp += MVAL_LEN;
              memcpy(mp, d->sssProof, PfSz);
              mp += PfSz;
              memcpy(mp, d->rsecProof, PfSz);
              mp += PfSz;
              if (d->held) {
                memcpy(mp, d->shard, d->shardLen);
                mp += d->shardLen;
              }
            }
          }
          rx->off = rx->anchor = V->recHead;
          rx->kept = 0;
          V->recNew = rx;
          V->behindAt = 0;
          /* a seat carried while the position was live, its word that nothing
           * more is owed it heard on those legs: held with the record */
          for (j = 0; j < N; ++j)
            if (j != V->self && recHeard(V, in, j)) {
#ifdef AC_TEST
              /* -o's release: this seat's first record of the word */
              if (V->test)
                trace(V, in->num, "%u owed nothing, held with the record: its word", j);
#endif
              rx->done[j >> 3] |= 1 << (j & 7);
            }
          rx->byName.k0 = r[REC_NAME];
          rx->byName.key = r + REC_NAME + 1;
          rx->byName.seq = 0;
          rx->byName.own = rx;
          tIns(&V->recName, &rx->byName);
          if (!V->recCount)
            V->recTail = V->recHead;
          V->recHead += len;
#ifdef AC_TEST
          if (V->test && V->test->ringStart) {
            if (Retention - V->recHead >= REC_HDR)
              PUT32(V->rec + V->recHead + REC_LEN, 0);
            V->recHead = 0;
            V->test->ringStart = 0;
          }
#endif
          ++V->recCount;
          V->c.retained = V->recCount;
          if ((V->c.retainedBytes += len) > V->c.retainedMost)
            V->c.retainedMost = V->c.retainedBytes;
#ifdef AC_TEST
          if (V->test)
            ++V->test->left;
#endif
          /* the current step moves over the link the position minted:
           * the live window's walk starts past it */
          memcpy(kInfo, in->link, CommitSz);
          kInfo[CommitSz] = DOM_RAT;
          for (i = 0; i < N; ++i) {
            Kdf->hkdf(CURIKM(V, i), PSK_MASK_SIZE, kInfo, CommitSz + 1, kNk, PSK_MASK_SIZE);
            memcpy(CURIKM(V, i), kNk, PSK_MASK_SIZE);
          }
          wipe(kNk, sizeof (kNk));
          /* a member under threshold, or with its last pass owed: the
           * position's assembly goes with its record, which places the
           * parts still landing [Bracha87 Section 3], in a table of its
           * own, and the position is let go.  Its machines stop here:
           * the ACS seat and the legs are the live window's */
          if (keptI) {
            struct inst *k;
            unsigned char *kt;

            k = keptI;
            kt = keptTab;
            keptI = 0;
            *k = *in;
            k->a = 0;
            k->oAcs = 0;
            k->rowUs = 0;
            k->aQ = 0;
            k->rAcs = 0;
            k->rCopy = 0;
            k->rCopyAt = 0;
            k->blob = 0;
            in->own = 0;                   /* its own proposal goes with it: its
                                            * value broadcast alone at a launch held */
            for (i = 0; i < 3 * N * N; ++i) {
              free(k->leg[i].f);
              k->leg[i].f = 0;
              k->leg[i].owed = 0;
              k->leg[i].fed = FED_NONE;      /* what the live machine was
                                              * fed: a fresh one is fed anew */
            }
            k->gOwed = k->aOwed = 0;
            /* and what they were to reply */
            memset(k->rDueG, 0, 2 * N * sizeof (*k->rDueG));
            memset(k->rLeg, 0, N * RLEG_ROW);
            k->ownDue = 0;
            k->legCnt = k->legGone = 0;
            k->rcvMem = 0;                 /* of the legs freed above */
            /* only the members kept: the rest is let go here, as the
             * position's end would have let it go */
            for (i = 0; i < N; ++i) {
              if (k->srch[i].kept && !k->srch[i].reported)
                continue;
              wipe(k->dist[i].unit, MVAL_LEN);
              free(k->dist[i].sig);
              free(k->dist[i].shard);
              free(k->dist[i].stash);
              k->dist[i].sig = k->dist[i].shard = k->dist[i].stash = 0;
              k->dist[i].sign = k->dist[i].held = 0;
              for (j = 0; j < N - 1; ++j) {
                wipe(EXCH(k, i, j).unit, MVAL_LEN);
                free(EXCH(k, i, j).buf);
                free(EXCH(k, i, j).stash);
                EXCH(k, i, j).buf = EXCH(k, i, j).stash = 0;
                EXCH(k, i, j).sign = EXCH(k, i, j).held = 0;
              }
              if (k->srch[i].triedK)
                wipe(k->srch[i].triedK, k->srch[i].kcap * KEY_LEN);
              free(k->srch[i].triedK);
              free(k->srch[i].shareLeaf);
              k->srch[i].triedK = k->srch[i].shareLeaf = 0;
            }
            k->rx = rx;
            k->endTick = V->ticks;
            rx->kept = k;
            /* a description it owes goes with it */
            for (i = 0; i < N; ++i)
              V->replyKept[i] |= k->descDue[i];
            V->kept[V->nKept++] = k;
            ++V->c.kept;
            for (i = 0; i < N; ++i)
              if (k->srch[i].kept && !k->srch[i].reported)
                ++V->c.keptMembers;
            instCarve(S, in, kt);
            trace(V, k->num, "its assembly kept with its record: members under threshold or owed a pass");
          }
          tDel(&V->liveName, &in->byName);
          instFree(S, in);
          memmove(&V->live[0], &V->live[1], (V->nLive - 1) * sizeof (V->live[0]));
          --V->nLive;
          V->sweepOld = 1;
        }
      }
    }
leaveMem:
    /* an agreement with its subset had, its own SUBSET or one
     * DISCOVERed, is let go at the abandon count, the sweeps of memory
     * the deployment holds it for: after that it records and sends
     * nothing and the library is not asked again, as at a library
     * abandon; unlike there, what the library returned before and this
     * seat has not yet said goes unsaid too.  Before its subset it is never
     * let go: a seat alone from the deal on, or cut off, keeps
     * re-sending the same rows under the same tag, and a seat that has
     * folded past the position sees that name as a past link and starts
     * its recover legs toward this one, which give it the subset it
     * missed */
#ifdef AC_TEST
    for (wi = 0; !V->letGo && wi < V->nLive; ++wi)
      TESTASSERT(!V->live[wi]->haveSubset || V->live[wi]->acsAbandoned || !PAST_ABANDON(V, V->live[wi]));
#endif
    for (wi = V->letGo ? 0 : V->nLive, V->letGo = 0; wi < V->nLive; ++wi) {
      I = V->live[wi];
      if (I->haveSubset && !I->acsAbandoned && PAST_ABANDON(V, I)) {
#ifdef AC_TEST
        /* -O L: held where another seat's recover leg has a machine here */
        if (V->test && V->test->letGoHeld) {
          for (j = 0; j < N * N && !(j % N != V->self && I->leg[2 * N * N + j].f); ++j)
            ;
          if (j < N * N) {
            ++V->test->letGoWaits;
            V->letGo = 1;
            continue;
          }
        }
#endif
        I->acsAbandoned = 1;
        V->sweepOld = 1;
        /* and what it owed unsaid goes with it, its first sends and its
         * replies, and a message of it the talk left held for the
         * framer: a send in hand of it goes at the talk's head, a pass's
         * step of it at the step's (no abandon count is given the
         * library, so its calls' sends, made before, are this seat's to
         * drop).  Its own value broadcast still waiting (a subset
         * DISCOVERed first) is for no member: it goes to the library no
         * more, and where the position is unfolded the value is said by
         * a leg alone, below; folded, it is for no member, as at its own
         * SUBSET */
#ifdef AC_TEST
        if (V->test) {
          for (j = 0; j < N * N * (Rounds + 1); ++j)
            V->test->letGoOwed += (I->oAcs[j] & 1) + (I->oAcs[j] >> 1 & 1) + (I->oAcs[j] >> 2 & 1);
          for (j = 0; j < N; ++j)
            V->test->letGoOwed += I->rDueA[j];
          V->test->letGoHand += !V->eGate && ((V->eActive && V->eI == I) || (V->held && V->heldI == I));
        }
#endif
        memset(I->oAcs, 0, N * N * (Rounds + 1) * sizeof (*I->oAcs));
        I->aOwed = 0;
        memset(I->rAcs, 0, N * RACS_ROW);
        memset(I->rDueA, 0, N * sizeof (*I->rDueA));
        if (V->held && V->heldI == I && !V->eGate) {
          V->held = 0;
          V->heldUnit = 0;
        }
        I->ownDue = 0;
        I->lagUntil = 0;
        trace(V, I->num, "ACS seat let go at its count, the subset %s", I->acsSubset ? "its own" : "DISCOVERed");
      }
    }
    /* a position unfolded here an abandon on, or whose agreement the round
     * ceiling abandoned -- the fold still lacks a member's sign part, or
     * the subset -- may be silence to every other seat: an agreement let go
     * or abandoned says nothing, as the ABAP README says of an abandon, and
     * one still running may have no re-send left.  This seat still has the
     * position to fold and its own value to say there, the row that starts
     * the others' recover legs toward it where their machines are gone: it
     * starts a bracha87Fig1 alone for its own value broadcast, the same
     * (initial, v) under the same tag with the same unit beside it, an
     * initiator's every message being of its one v.  At that machine's
     * abandon count, the link still unfolded, it starts one again.  A
     * subset had before its own broadcast went leaves that value for no
     * member, and it is still this seat's to say.  The agreement is not
     * tried again, subset or none, since one started again could say
     * something else under the same tag: what the fold lacks comes by
     * recovery, a member's sign part, or a subset DISCOVERed from seats
     * that folded the position */
#ifdef AC_TEST
    for (wi = 0; wi + 1 < V->nLive; ++wi)
      TESTASSERT(V->live[wi]->stepped);
#endif
    /* the newest alone can be: each launches on the fold before it */
    if (V->nLive && !(I = V->live[V->nLive - 1])->stepped && !I->ownDue && (I->launched || I->haveSubset)
     && (I->acsAbandoned || PAST_ABANDON(V, I))
     && (!LEG(I, V->self, V->self).f
      || (bracha87Fig1State(LEG(I, V->self, V->self).f) & BRACHA87_F1_ABANDONED))
     && !V->quiet && !lMem) {
ownAlone:
      g = &LEG(I, V->self, V->self);
      if (g->f) {
        TESTASSERT(!g->owed && !(V->eActive && V->eGate && V->eG == g));
        /* the replies it owed go with it, as the keep's do: a fresh
         * machine holds no echo or ready to reply with */
        for (lgBit = 2 * (g - I->leg), lgTo = 0; lgTo < N; ++lgTo) {
          I->rDueG[lgTo] -= !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (1 << (lgBit & 7)))
                          + !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (2 << (lgBit & 7)));
          I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] &= ~(3 << (lgBit & 7));
        }
        free(g->f);
        memset(g, 0, sizeof (*g));
        --I->legCnt;
        --I->legGone;
      }
      if (!(g->f = TESTALLOC(V, AC_MEM_OWN, 5, calloc(1, bracha87Fig1Sz(N - 1, CommitSz - 1, MaxByz + 1))))) {
        /* this seat's memory refused it: the next call tries again */
        ++V->c.ownMem;
        lMem = 1;
        goto launchNone;
      }
      pr = bracha87Fig1Init(g->f, N - 1, MaxByz, CommitSz - 1, MaxByz + 1, V->self, V->self, Abandon, 1);
      TESTASSERT(!pr);                  /* its refusals are parameters derive validated */
      g->swept = g->said = us;
      pr = bracha87Fig1Initiator(g->f, I->own->apex);
      TESTASSERT(!pr);                  /* the initiator, once, at its start */
      ++I->legCnt;
      memcpy(g->v, I->own->apex, CommitSz);
      g->fed = FED_BOTH;
      g->owed = OWED(BRACHA87_INITIAL);
      ++I->gOwed;
      OWES(V, I);
      if (I->stepped) {
        ++V->c.heldRepeated;
        trace(V, I->num, "a launch held, a member short here and the position's machines gone: its own value broadcast alone, a bracha87Fig1");
      } else {
        ++V->c.repeated;
        trace(V, I->num, "an abandon on, the position unfolded: its own value broadcast alone, a bracha87Fig1");
      }
      fX = fS = V->self;
      bracha87Fig1Input(g->f, BRACHA87_INITIAL, V->self, I->own->apex, 0, f1out);
      nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, V->self, 0, 0, f1out);
      f1site = SITE_OWN;
      goto runF1;
ownAloneDone:
      goto work;
    }
    /* a launch begun and refused by this seat's memory is taken again,
     * once a call; none after the chain's last link */
    TESTASSERT(!V->launchDue || !V->lastLink);  /* a launch begins only before the last link, every fold behind it */
    if (V->launchDue && !V->quiet) {
      if (lMem)
        goto launchNone;
      goto launch;
    }
    /* the end run: the chain ended at the last link folded, and nothing
     * launches.  Once that link's machines are at their count and every
     * member of it is reported or kept here, it leaves the live window
     * and its record is the retention's; for an abandon from then a row
     * naming a record starts recover legs, so a seat behind is carried
     * to the end, and once that abandon is out and every record's
     * machines are let go the seat is quiet: what the framer holds
     * goes, and acWork returns none once it has.  A member short here
     * holds it as it holds a launch: a seat that cannot have the
     * message is slow, not stopped */
    if (V->lastLink && !V->nLive && !V->lastGone) {
      TESTASSERT(V->legTicks);          /* the go's the first */
      V->lastGone = V->legTicks;
      trace(V, V->lastLink, "the last link gone from the live window: its record carries a seat behind for an abandon");
    }
    if (!V->quiet && END_SHUT(V) && !V->nKept) {
      V->quiet = 1;
      trace(V, V->lastLink, "the end run over: nothing live, nothing kept; quiet");
    }
    if (!V->quiet && V->folded == V->launched) {
      /* the last position folded has every member's message here first:
       * assembled, or its verdict otherwise */
      TESTASSERT(V->folded);              /* launchDue holds every pass before the first (the launch above) */
      for (lI = 0, lw = V->nLive ? V->nLive - 1 : 0; lw < V->nLive + V->nKept; ++lw)  /* live, the newest */
        if ((lI = lw < V->nLive ? V->live[lw] : V->kept[lw - V->nLive])->num == V->folded)
          break;
      if (lw < V->nLive + V->nKept) {
        /* a member short of parts first: one whose search this seat's
         * memory owes lacks nothing another seat can send */
        for (lj = 0; lj < N; ++lj)
          if (lj != V->self && BKR94ACS_BIT_TST(lI->subset, lj) && !lI->verdict[lj] && !lI->srch[lj].owed)
            break;
        if (lj == N)
          for (lj = 0; lj < N && (lj == V->self || !BKR94ACS_BIT_TST(lI->subset, lj) || lI->verdict[lj]); ++lj)
            ;
        TESTASSERT(lj == N || !lI->srch[lj].reported);  /* reported only with a verdict */
        if (lj < N) {
          ++V->c.launchHeld;
          /* left the live window, its machines gone, it says nothing
           * under its name, and only a row of this seat's naming a
           * position another seat retains starts that seat's recover
           * legs toward it, which carry the parts the member lacks
           * here: its own value broadcast alone, as at a position
           * unfolded an abandon on, and again at its abandon count */
          TESTASSERT(lw < V->nLive || (lI->rx && lI->own));  /* kept with its record and its own, all
                                                              * reported before either goes */
          if (!lMem && !lI->srch[lj].owed && lw >= V->nLive
           && (!LEG(lI, V->self, V->self).f
            || (bracha87Fig1State(LEG(lI, V->self, V->self).f) & BRACHA87_F1_ABANDONED))) {
            I = lI;
            goto ownAlone;
          }
          goto launchNone;
        }
      }
      if (V->lastLink)
        goto launchNone;
      /* past the caller's end its call is the reason: every position it
       * launches carries the end, until the chain ends */
      if (!V->pend && !V->avail && !V->aheadNew && !V->ended) {
        kn.k0 = V->chain[0];
        kn.key = V->chain + 1;
        kn.seq = 0;
        if (!(tn = tLow(&V->ahName, &kn)) || tn->k0 != kn.k0 || memcmp(tn->key, kn.key, CommitSz - 1))
          goto launchNone;
      }
      goto launch;
    }
launchNone:

    /*
     * The talk, while nothing is held and the seat is not quiet.  In
     * order: the send in hand, to its next recipient; then the next
     * stop with a turn to take: another seat's, a reply owed it; this
     * seat's own, a reply to itself; the pass's steps that say nothing,
     * back to back, while none of its re-sends waits to be said; an
     * instance that owes a send it has taken -- the oldest live
     * instance first -- legs before ACS; the pass's next re-send, or
     * its next step -- for every live
     * instance in turn, its ACS seat's sweep, a step at a time until it
     * returns 0, then one sweep to each of its legs, and for every kept
     * assembly the sweeps to its legs; and, no pass in hand, the value
     * broadcast of a link launched, the oldest first.  A step's ACCEPT,
     * DECIDED, SUBSET and ABANDON run when it is taken.  Every message
     * leaves through the loop's one Put.  An ACS send at round 0 is X's
     * value broadcast: it goes out as class 1, v from the instance and
     * the unit beside its INITIAL.
     */
    while (!V->held && !V->quiet) {
      if (V->eActive && V->eI->gone) {
        V->eActive = 0;                   /* its record let go mid-send:
                                           * the position is abandoned here */
#ifdef AC_TEST
        if (V->test)
          ++V->test->heldGone;
#endif
        continue;
      }
      if (V->eActive && !V->eGate && V->eI->acsAbandoned && !V->eI->ceiling) {
        V->eActive = 0;                   /* its agreement let go mid-send,
                                           * at the work the talk yields
                                           * to: it says nothing after */
        continue;
      }
      if (V->eActive) {
        /* the instance the send is of: an ACS row's, the value
         * broadcast's (class 1 is ACS round 0), or the leg's */
        inst = V->eGate ? V->eG->f : bkr94acsInstance(V->eI->a, V->eX, V->eS, V->eK);
        TESTASSERT(inst);
        /* an INITIAL goes to the seats not recorded as holding it when
         * its send begins: one recorded since still gets it; a first
         * INITIAL to every other seat */
        if (!V->eJ && !V->eU) {
          heardOk = V->eKind == BRACHA87_INITIAL;
          if ((V->eHeardOk = heardOk)) {
            memset(V->eHeard, 0, BITS(N));
            for (rj = 0; rj < N; ++rj)
              if (V->eCls == AC_CLS_RCV ? (rj == V->eS || rj == V->eR) && bracha87Fig1Holder(inst, FIDX(rj, V->eS))
                                        : bracha87Fig1Holder(inst, rj))
                V->eHeard[rj >> 3] |= 1 << (rj & 7);
          }
        }
        cv = V->eCls == AC_CLS_ACS ? 0
           : V->eCls >= AC_CLS_LEG && V->eKind == BRACHA87_INITIAL ? V->eG->v
           : bracha87Fig1Value(inst, V->eKind == BRACHA87_INITIAL ? BRACHA87_INITIAL_ALL
                                   : V->eKind == BRACHA87_ECHO ? BRACHA87_ECHO_ALL : BRACHA87_READY_ALL);
        TESTASSERT(cv || V->eCls == AC_CLS_ACS);
        while (V->eJ < N && !V->held && !V->quiet) {
          rj = V->eJ;
          /* the unit, beside the INITIAL that just left for this seat:
           * its sign part, then, for a payload, its data part */
          if (V->eU) {
            /* a recover leg's description, the third part: the
             * position's subset and every member's agreed value, the
             * same bytes from every seat that folded it */
            if (V->eU == 3) {
              unsigned int dl;
              unsigned int m;

              memcpy(V->ubuf, V->eI->subset, BITS(N));
              for (dl = BITS(N), m = 0; m < N; ++m)
                if (BKR94ACS_BIT_TST(V->eI->subset, m)) {
                  memcpy(V->ubuf + dl, m == V->self && V->eI->own ? V->eI->own->apex : VAL(V->eI, m), CommitSz);
                  dl += CommitSz;
                }
              emit(V, V->eI->num, V->eI->prev, rj, AC_TAG_BYTE(AC_CLS_RCV, BRACHA87_BESIDE, AC_PART_DESC),
                   V->eX, V->eR, V->eS, V->ubuf, dl, &V->held);
              V->eU = 0;
              ++V->eJ;
              continue;
            }
            if (V->eU == 1 || V->eU == 4) {
              /* the sign part masks under this position's key with rj */
              kI = V->eI;
              kJ = rj;
              kSite = 0;
              goto keyWalk;
keyWalkTalkDone:
              ;
            }
            /* the part's source: this seat's own distribution, or its
             * held unit of X */
            pu.sig0 = pu.sig1 = pu.apex1 = 0;
            if ((pu.own = V->eX == V->self) && V->eI->rx && !V->eI->own) {
              const unsigned char *rp;
              const unsigned char *mp;
              unsigned int m;

              /* a recover leg of this seat's own value: its own member
               * entry in the record, every recipient's leaf, proofs and
               * shard, found at each send, since a newer copy moves the
               * record */
              rp = V->rec + V->eI->rx->off;
              for (mp = rp + REC_HDR, m = GET16(rp + REC_MEMB); m > 1 && mp[RM_SEAT] != V->self; --m)
                mp += RM_HDR + SigLen + RM_BODY(mp[RM_KIND], 0, GET32(mp + RM_SHLEN));
              pu.sig = mp + RM_HDR;
              pu.apex = mp + RM_APEX;
              pu.origHash = mp + RM_APEX + CommitSz;
              pu.sssRoot = mp + RM_APEX + 2 * CommitSz;
              pu.rsecRoot = mp + RM_APEX + 3 * CommitSz;
              pu.succ = mp + RM_APEX + 4 * CommitSz;
              pu.leaf = mp + RM_HDR + SigLen;
              pu.sssPf = pu.leaf + (N - 1) * MVAL_LEN;
              pu.rsecPf = pu.sssPf + (N - 1) * PfSz;
              pu.shard = pu.leaf + RM_LEAVES;
              pu.shardLen = GET32(mp + RM_SHLEN);
              pu.kind = mp[RM_KIND] & (RM_END - 1);
              pu.end = (mp[RM_KIND] & RM_END) != 0;
            } else if (pu.own) {
              const struct own *o;

              o = V->eI->own;
#ifdef AC_TEST
              if (V->eU == 4 || V->eU == 5)
                o = o->alt;             /* -f 13: the second value's sign part, or data */
#endif
              pu.sig = o->sig;
              pu.sig0 = o->sig0;
              pu.sig1 = o->sig1;
              pu.apex1 = o->apex1;
              pu.apex = o->apex;
              pu.succ = o->succ;
              pu.origHash = o->origHash;
              pu.sssRoot = o->sssRoot;
              pu.rsecRoot = o->rsecRoot;
              pu.leaf = OWN_LEAF(o, 0);
              pu.sssPf = OWN_SSSPF(o, 0);
              pu.rsecPf = OWN_RSECPF(o, 0);
              pu.shard = o->shards;
              pu.shardLen = o->shardLen;
              pu.kind = o->kind;
              pu.end = o->end;
            } else {
              const struct dist *d;

              d = &V->eI->dist[V->eX];
              pu.sig = d->sig;
              pu.apex = d->apex;
              pu.succ = d->succ;
              pu.origHash = d->origHash;
              pu.sssRoot = d->sssRoot;
              pu.rsecRoot = d->rsecRoot;
              pu.leaf = d->unit;
              pu.sssPf = d->sssProof;
              pu.rsecPf = d->rsecProof;
              pu.shard = d->shard;
              pu.shardLen = d->shardLen;
              pu.kind = d->kind;
              pu.end = d->end;
            }
            emit(V, V->eI->num, V->eI->prev, rj, AC_TAG_BYTE(V->eCls, BRACHA87_BESIDE, V->eU == 2 || V->eU == 5 ? AC_PART_DATA : AC_PART_SIGN),
                 V->eX, V->eR, V->eS,
                 V->ubuf, unitPut(S, &pu, V->self, V->eX, rj, kIkm, V->eU == 2 || V->eU == 5 ? AC_PART_DATA : AC_PART_SIGN, V->ubuf), &V->held);
            wipe(kIkm, sizeof (kIkm));
            V->heldUnit = V->held != 0;
            /* the data part follows a payload's sign part, none rides
             * beside a rotation or a noop; on a recover leg the
             * description follows */
#ifdef AC_TEST
            if (V->eU == 4 && V->test && V->test->poolWhole) {
              V->eU = 5;                /* -f 13:w: its data part next, the unit whole */
              continue;
            }
            if (V->eU == 4 || V->eU == 5) {  /* -f 13: that part or unit alone, this send */
              V->eU = 0;
              ++V->eJ;
              continue;
            }
#endif
            if (V->eU == 1 && !pu.kind)
              V->eU = 2;
            else if (V->eCls == AC_CLS_RCV)
              V->eU = 3;
            else {
              V->eU = 0;
              ++V->eJ;
            }
            continue;
          }
          /* an INITIAL to the seats not recorded as holding it; a READY
           * re-sent to the seats its instance still owes; an ECHO
           * re-sent to each bracha87Fig1EchoRecipient; a first INITIAL
           * of a value broadcast or a leg to every other seat, self
           * having been fed where it launched; a reply to its one seat */
          /* an ECHO's re-send goes to every process, a recover leg's to
           * its two (sERecip, above) */
          TESTASSERT(!V->eERecip || BRACHA87_BIT_TST(V->sERecip, rj) || (V->eCls == AC_CLS_RCV && rj != V->eS && rj != V->eR));
          if ((V->eCls == AC_CLS_RCV && rj != V->eS && rj != V->eR)
           || (V->eOne && rj != V->eTo)
           || (V->eHeardOk && BRACHA87_BIT_TST(V->eHeard, rj))
           || (V->eRecip && !BRACHA87_BIT_TST(V->sRecip, rj))
           || (rj == V->self && V->eCls != AC_CLS_ACS && V->eKind == BRACHA87_INITIAL)
           || (V->eSweep && V->sMore && !V->eOne && !V->eGate
               && (V->eCls == AC_CLS_ACS || (V->eCls == AC_CLS_DIST && V->eKind != BRACHA87_INITIAL))
               && (V->eI->saidG[SAIDG_AT(V)] == V->eI->sweepGen
                || V->eI->saidG[SAIDG_AT(V)] == (V->eI->sweepGen == 1 ? 255 : V->eI->sweepGen - 1)))) {
            ++V->eJ;
            continue;
          }
          /* counted where its tick has gone by: a value's, since it was
           * said; a leg's, at any sweep, which comes a leg tick from the
           * leg's making or its last sweep, so one still held then was
           * said, or left, later than that tick's own send.  Either way
           * the seat had more to send before it than its tick (unitLate) */
          if (V->eCls != AC_CLS_ACS && V->eSweep && V->eKind == BRACHA87_INITIAL && UNITHELD(V, rj, us)) {
            if (V->eCls == AC_CLS_LEG || (V->eCls == AC_CLS_DIST && us - V->eI->saidUs[rj] >= (unsigned long)TickMs * 1000))
              ++V->c.unitLate;
            ++V->eJ;
            continue;
          }
          /* a row proves a position only once its name is minted here, and
           * that took the fold of every one before it, its subset held */
          TESTASSERT(V->eI->num >= NAMED(V, rj) || V->eI->haveSubset);
          if (OWED_PAST(V, rj)) {
#ifdef AC_TEST
            if (!V->test || !(V->test->sayPast & 2))
#endif
            {
#ifdef AC_TEST
              if (V->test && V->eCls == AC_CLS_DIST)
                ++V->test->outPast;
#endif
              ++V->c.unitPast;
              ++V->eJ;
              continue;
            }
          }
          /* this seat's (initial, v), its unit beside it, to this seat
           * again no sooner than its ECHO, the word that it holds both,
           * could have come (UNITHELD); a row at a sweep only if its
           * broadcast's newest first saying came before the sweep ahead
           * of it began, a base tick or more ago, the mark then cleared
           * so it holds the next sweeps nothing; the sweeps a base tick
           * apart on their own stamp, which nothing said moves but by the
           * turns the other sends take ahead of a sweep */
#ifdef AC_TEST
          if (V->test && V->eKind == BRACHA87_INITIAL && V->eI->num < NAMED(V, rj)) {
            if (!V->eSweep && V->eCls == AC_CLS_LEG)
              ++V->test->firstPast;
            else if (V->eSweep && V->eCls == AC_CLS_DIST && BKR94ACS_BIT_TST(V->eI->subset, V->self))
              ++V->test->owedPast;
          }
#endif
#ifdef AC_TEST
          if (V->test && V->eSweep && V->eCls != AC_CLS_ACS && V->eKind == BRACHA87_INITIAL && rj != V->self) {
            unsigned int li;

            for (li = 0; li < sizeof (V->test->gone) / sizeof (V->test->gone[0]) && li < V->test->goneN; ++li)
              if (V->test->gone[li].cls == V->eCls && V->test->gone[li].x == V->eX && V->test->gone[li].to == rj
               && !memcmp(V->test->gone[li].key, V->eI->prev, sizeof (V->test->gone[li].key))
               && us - V->test->gone[li].at < (unsigned long)(V->eCls == AC_CLS_LEG ? LegTickMs : TickMs) * 1000
                                              - (V->eCls == AC_CLS_LEG ? V->legTalkUs : V->talkUs)) {
                ++V->test->sweptSoon[2];
                break;
              }
          }
#endif
          V->eAgeUs = us - (V->eCls == AC_CLS_DIST && !V->eGate && V->eKind == BRACHA87_INITIAL ? V->eI->initUs[UNIT_AT(V->eCls, V->eX, rj)]
                                                                                              : V->eI->launchUs);
          /* a leg's sweeps fall at whole passes, where a turn's place in
           * its pass moves it by its cadence's own send at most, so its
           * hold counts from that much before */
          if (V->eCls != AC_CLS_ACS && V->eKind == BRACHA87_INITIAL && rj != V->self) {
            V->eI->initUs[UNIT_AT(V->eCls, V->eX, rj)] = us - (V->eCls == AC_CLS_LEG ? V->legTalkUs : V->eGate ? V->talkUs : 0);
            if (V->eCls == AC_CLS_DIST)
              V->eI->saidUs[rj] = us;
          }
          else if (V->eSweep && V->sMore && !V->eOne && !V->eGate && V->eCls <= AC_CLS_DIST)
            V->eI->saidG[SAIDG_AT(V)] = 0;
#ifdef AC_TEST
          /* -z l: the first saying lost, its hold set as if it left */
          if (V->test && V->test->lose && V->eCls == AC_CLS_DIST && !V->eGate && !V->eSweep
           && V->eKind == BRACHA87_INITIAL && rj != V->self) {
            ++V->test->lost;
            ++V->eJ;
            continue;
          }
          /* -f 13: to seat t, the second value's sign part alone, at the
           * first send: held there with no (initial, v) to judge it by,
           * and seat t, holding no INITIAL, is sent the first's with its
           * unit at the next sweep */
          if (rj == S->t && V->eCls == AC_CLS_DIST && V->eX == V->self && V->eKind == BRACHA87_INITIAL
           && V->eI->own && V->eI->own->alt && !V->eI->own->altDealt) {
            V->eI->own->altDealt = 1;
            V->eU = 4;
            continue;
          }
#endif
          /* the sweep's row to rj: what rj has not said it holds, or a
           * turn the step fired, which the library returns the same way */
          if (V->eSweep && rj != V->self) {
            ++SEATC(V, rj).swept;
            /* the step completing the pass carries no re-send, only the
             * INITIALs its turns fire (bkr94acs.h) */
            TESTASSERT(V->swPhase != SW_ACS || V->sMore || (V->eCls == AC_CLS_ACS && V->eKind == BRACHA87_INITIAL));
            if (V->swPhase == SW_ACS && V->sRows && V->sMore)
              ++SEATC(V, rj).sweptRow;
            if (V->swPhase == SW_ACS && !V->sMore)
              ++SEATC(V, rj).sweptTurn;
            else if (V->eGate || (V->eCls == AC_CLS_DIST && V->eKind == BRACHA87_INITIAL))
              /* a position with a record has left the live window, past
               * four ticks; one rebuilt from it has no launch here */
              ++V->c.sweepAge[V->eI->rx ? 3 : V->eAgeUs / 1000 < TickMs ? 0
                            : V->eAgeUs / 1000 < 2UL * TickMs ? 1
                            : V->eAgeUs / 1000 < 4UL * TickMs ? 2 : 3];
          }
          /* a row said for the first time: a step's, or a turn the sweep's
           * completing step fires, never a reply, which another seat's
           * arrivals draw; its re-send waits the sweep after next (above),
           * and the agreement's sweeps keep their cadence, which nothing
           * another seat sends moves but by the first sends and replies it
           * draws, which go ahead of a sweep */
          if (V->eCls <= AC_CLS_DIST && !V->eGate && !V->eOne && (!V->eSweep || !V->sMore))
            V->eI->saidG[SAIDG_AT(V)] = V->eI->sweepGen;
          /* the first INITIAL of this seat's value broadcast to rj, the
           * step's and no sweep's: its round trip starts */
          /* a DIST INITIAL leaves from its dealer alone, never to itself (skipped above) */
          TESTASSERT(V->eCls != AC_CLS_DIST || V->eKind != BRACHA87_INITIAL || (V->eX == V->self && rj != V->self));
          if (V->eCls == AC_CLS_DIST && !V->eGate && !V->eSweep && V->eKind == BRACHA87_INITIAL
           && V->rttNum[rj] != V->eI->num) {
            V->rttNum[rj] = V->eI->num;
            V->rttUs[rj] = us;
            V->rttOpen[rj] = 1;
          }
          if (V->eOne) {
            if (rj != V->self)
              ++SEATC(V, rj).replied;
            if (V->eKind == BRACHA87_ECHO)
              ++V->c.replyEcho;
            else
              ++V->c.replyReady;
          }
          if (V->eCls != AC_CLS_ACS && V->eKind == BRACHA87_INITIAL) {
            /* the unit follows the INITIAL, except to the dealer of a
             * leg: X dealt this seat's unit and holds it, so X gets the
             * INITIAL alone and supplies its own unit */
            if (V->eCls == AC_CLS_LEG && rj == V->eX)
              ++V->eJ;
            else
              V->eU = 1;
            cj = cv;
#ifdef AC_TEST
            /* -f 13: to seats 0..t-1, the second value's (initial, v)
             * beside the first's unit */
            if (V->eCls == AC_CLS_DIST && V->eX == V->self && rj < S->t && V->eI->own && V->eI->own->alt)
              cj = V->eI->own->alt->apex;
#endif
            emit(V, V->eI->num, V->eI->prev, rj, AC_TAG_BYTE(V->eCls, BRACHA87_INITIAL, 0), V->eX, V->eR, V->eS, cj, CommitSz, &V->held);
            continue;
          }
          ++V->eJ;
          /* every ECHO and READY says whether this seat holds the
           * initiator's INITIAL and what rode beside it; a READY says
           * the rest.  The tag's bits per class and kind: AC_TAG_TO_ANN */
          ann = 0;
          if (V->eKind != BRACHA87_INITIAL && HOLDS(bracha87Fig1State(inst)))
            ann |= V->eKind == BRACHA87_READY ? (V->eCls == AC_CLS_ACS ? 0 : 1 << 2) : 1 << AC_TAG_ANN_SHIFT;
          if (V->eKind == BRACHA87_READY) {
            if (bracha87Fig1State(inst) & BRACHA87_F1_ACCEPTED)
              ann |= BRACHA87_ANN_ACCEPTED << AC_TAG_ANN_SHIFT;
            if (BRACHA87_BIT_TST(bracha87Fig1Received(inst), V->eCls == AC_CLS_RCV ? FIDX(rj, V->eS) : rj))
              ann |= BRACHA87_ANN_RECEIVED << AC_TAG_ANN_SHIFT;
          }
          if (V->eCls == AC_CLS_ACS)
            emit(V, V->eI->num, V->eI->prev, rj, AC_TAG_BYTE(AC_CLS_ACS, V->eKind, V->eVal) | ann, V->eX, V->eK, V->eS, 0, 0, &V->held);
          else
            emit(V, V->eI->num, V->eI->prev, rj, AC_TAG_BYTE(V->eCls, V->eKind, 0) | ann, V->eX, V->eR, V->eS, cv, CommitSz, &V->held);
        }
        if (V->held) {
          V->heldI = V->eI;
          V->flGo = 1;
        }
        if (V->eJ >= N)
          V->eActive = 0;
        continue;
      }
      V->eJ = V->eU = 0;
      V->eRecip = V->eERecip = V->eSweep = V->eOne = 0;
      /*
       * BPR leaves the order of a bounded egress to its caller.  Here
       * it is an elevator over the seats, a stop each: at another
       * seat's stop a reply owed it, at this seat's own its replies to
       * itself and then its own word.  At a stop with a turn to take
       * the car takes one -- a reply, or one send to its recipients --
       * and moves on; a stop with none it passes, so a talk with one
       * stop busy serves that stop alone, and the talk is done when
       * every stop is passed.  A reply is one message for one arrival,
       * at its sender's rate (bracha87Fig1.h), a copy's at most one a tick
       * a row (copyBudget): a seat that sends faster
       * than this one can answer fills its own stop and no other, and
       * this seat's own word, its pass and so its clock among it, waits
       * at most one turn at each other stop.  No count and no clock: a
       * seat answered late is answered all the same, which the
       * asynchronous model allows, and a delay costs only latency.  Of
       * another seat's stop, the oldest instance owing it first, a
       * leg's before an ACS instance's; of a machine still running
       * here, since a record's leg at its count, or an ACS seat that
       * stopped, is silence.
       */
      if (V->flGo) {
        V->flGo = V->flIdle = 0;
        if (++V->fl == N)
          V->fl = 0;
      }
      /* the description alone a record owes this stop, read from the
       * record: under the first member that is not this stop, no leg of
       * that member behind it, and at most one a tick on its rows
       * (DESC_OWED), beside the newest record's it is said unasked */
      if (V->descTo[V->fl] && !TESTDESCHELD(V)) {
        const unsigned char *rp;
        const unsigned char *sb;
        const unsigned char *vp;
        const unsigned char *nm;
        unsigned int num;
        unsigned int dl;
        unsigned int m;

        I = 0;
descAlone:
        if (I) {
          I->descDue[V->fl] = 0;
          sb = I->subset;
          vp = I->val;
          nm = I->prev;
          num = I->num;
        } else {
          rp = V->rec + V->descTo[V->fl]->off;
          V->descTo[V->fl] = 0;
          sb = rp + REC_SUBSET;
          vp = rp + REC_VALS;
          nm = rp + REC_NAME;
          num = GET32(rp + REC_NUM);
        }
        V->eX = N;
        memcpy(V->ubuf, sb, BITS(N));
        for (dl = BITS(N), m = 0; m < N; ++m)
          if (BKR94ACS_BIT_TST(sb, m)) {
            memcpy(V->ubuf + dl, vp + m * CommitSz, CommitSz);
            dl += CommitSz;
            if (V->eX == N && m != V->fl)
              V->eX = m;
          }
        V->eOne = 1;
        if (!I && NAMED(V, V->fl) < num)
          trace(V, num, "nothing live, and %u has named no position past %u: the newest record's description to it", V->fl, NAMED(V, V->fl));
        else {
          ++V->c.descAlone;
          trace(V, num, "a row of %u names this %s, which holds nothing to carry it: its description alone", V->fl, I ? "position" : "record");
        }
        emit(V, 0, nm, V->fl, AC_TAG_BYTE(AC_CLS_RCV, BRACHA87_BESIDE, AC_PART_DESC),
             V->eX, V->fl, V->self, V->ubuf, dl, &V->held);
        if (V->held) {
          V->heldI = 0;
          V->flGo = 1;
        }
        continue;
      }
      for (wi = LIVE_AT(V, V->replyAt[V->fl]); wi < V->nLive && !V->live[wi]->descDue[V->fl]
           && !V->live[wi]->rDueG[V->fl] && !V->live[wi]->rDueA[V->fl]; ++wi)
        ;
      V->replyAt[V->fl] = LIVE_NUM(V, wi);
      if (wi == V->nLive && !V->replyKept[V->fl])
        wi = V->nLive + V->nKept;
#ifdef AC_TEST
      {
        unsigned int at;

        for (at = 0; at < wi; ++at) {
          I = at < V->nLive ? V->live[at] : V->kept[at - V->nLive];
          TESTASSERT(I->gone || (!I->descDue[V->fl] && !I->rDueG[V->fl] && !I->rDueA[V->fl]));
        }
      }
#endif
      for (; wi < V->nLive + V->nKept; ++wi) {
        unsigned char *rr;

        V->eI = wi < V->nLive ? V->live[wi] : V->kept[wi - V->nLive];
        if (V->eI->gone)
          continue;
        if (V->eI->descDue[V->fl] && !TESTDESCHELD(V)) {
          I = V->eI;
          goto descAlone;
        }
        while (V->eI->rDueG[V->fl]) {
          rr = V->eI->rLeg + V->fl * RLEG_ROW;
          for (sx = V->eI->rAtG[V->fl]; !(rr[sx >> 3] & (1 << (sx & 7)));)
            sx += !(sx & 7) && !rr[sx >> 3] ? 8 : 1;
#ifdef AC_TEST
          {
            unsigned int at;

            for (at = 0; at < sx; ++at)
              TESTASSERT(!(rr[at >> 3] & (1 << (at & 7))));
          }
#endif
          V->eI->rAtG[V->fl] = sx;
          rr[sx >> 3] &= ~(1 << (sx & 7));
          --V->eI->rDueG[V->fl];
          V->eG = &V->eI->leg[sx >> 1];
          /* owed only by runF1, of its machine: a leg's free clears its
           * bits, an instance's takes the row with it */
          TESTASSERT(V->eG->f);
          if (bracha87Fig1State(V->eG->f) & BRACHA87_F1_ABANDONED) {
#ifdef AC_TEST
            if (V->test)
              ++V->test->replySkipped;
#endif
            continue;
          }
          V->eKind = BRACHA87_ECHO + (sx & 1);
          V->eTo = V->fl;
          V->eOne = 1;
          sx >>= 1;
          goto legNamed;
        }
        if (!V->eI->rDueA[V->fl])
          continue;
        TESTASSERT(wi < V->nLive);      /* the keep clears its ACS replies and has no ACS */
        /* the row read from the first that may be owed, a byte at a time
         * past the empty ones: the rounds in hand come first */
        rr = V->eI->rAcs + V->fl * RACS_ROW;
        for (sx = V->eI->rAtA[V->fl]; !(rr[sx >> 3] & (1 << (sx & 7)));)
          sx += !(sx & 7) && !rr[sx >> 3] ? 8 : 1;
#ifdef AC_TEST
        {
          unsigned int at;

          for (at = 0; at < sx; ++at)
            TESTASSERT(!(rr[at >> 3] & (1 << (at & 7))));
        }
#endif
        V->eI->rAtA[V->fl] = sx;
        rr[sx >> 3] &= ~(1 << (sx & 7));
        --V->eI->rDueA[V->fl];
        V->eKind = BRACHA87_ECHO + (sx & 1);
        sx = sx / 2 % (N * N) * (Rounds + 1) + sx / 2 / (N * N);
        V->eVal = (RAVAL(V->eI)[sx] >> 2 * (V->eKind - BRACHA87_ECHO)) & 3;
        V->eTo = V->fl;
        V->eOne = 1;
        goto acsNamed;
      }
      V->replyKept[V->fl] = TESTDESCHELD(V);  /* none kept owes it, but a description the test holds */
      if (V->fl == V->self)
        goto ownStop;
nextStop:
      if (++V->fl == N)
        V->fl = 0;
      if (++V->flIdle < N)
        continue;
      V->flIdle = 0;
      break;
ownStop:
      /* this seat's own word, in its order: what moves the links in
       * hand first, what an instance owes, whose ECHO and READY carry
       * the word that retires another seat's re-send toward this one;
       * then the pass, this seat's re-sends.  Last, and only with no
       * pass in hand, new business: a launched link's value broadcast,
       * which starts an instance at every other seat, each owing its
       * ECHO and READY and re-sending them until answered.  Ahead of
       * all of it, a pass in hand with none of its re-sends waiting
       * takes its steps: a step costs the wire nothing until it finds a
       * re-send, and a turn of the wire for each would hold the pass,
       * and the tick behind it, for as many turns as the seat holds
       * instances and legs, whatever the physics; what a step finds
       * waits its turn below.  An instance that owes: the oldest first */
      if (V->swPhase != SW_IDLE && V->sA >= V->sN && !V->eActive)
        goto passStep;
      for (sx = LIVE_AT(V, V->owedAt); sx < V->nLive && !V->live[sx]->gOwed && !V->live[sx]->aOwed; ++sx)
        ;
      V->owedAt = LIVE_NUM(V, sx);
      if (sx == V->nLive) {
        if (V->owedKept)
          for (; sx < V->nLive + V->nKept && (V->kept[sx - V->nLive]->gone || !V->kept[sx - V->nLive]->gOwed); ++sx)
            ;
        else
          sx = V->nLive + V->nKept;
        V->owedKept = sx < V->nLive + V->nKept;
      }
#ifdef AC_TEST
      {
        unsigned int at;

        for (at = 0; at < sx; ++at) {
          I = at < V->nLive ? V->live[at] : V->kept[at - V->nLive];
          TESTASSERT(I->gone || (!I->gOwed && !I->aOwed));
        }
      }
#endif
      if (sx < V->nLive + V->nKept)
        V->eI = sx < V->nLive ? V->live[sx] : V->kept[sx - V->nLive];
      if (sx < V->nLive + V->nKept && V->eI->gOwed) {
        /* its next leg that owes, among the N x N legs and the recover
         * legs: of this seat's to a returner, of another's to this seat */
        for (;;) {
          V->eG = &V->eI->leg[V->eI->gScan];
          if (V->eG->owed)
            break;
          if (++V->eI->gScan == 3 * N * N)
            V->eI->gScan = 0;
        }
        sx = V->eI->gScan;
legNamed:
        V->eX = sx % (N * N) / N;
        V->eS = sx % N;
        V->eR = 0;
        V->eCls = V->eX == V->eS ? AC_CLS_DIST : AC_CLS_LEG;
        if (sx >= N * N) {
          V->eCls = AC_CLS_RCV;
          if (sx < 2 * N * N) {
            V->eR = V->eS;
            V->eS = V->self;
          } else
            V->eR = V->self;
        }
        V->eGate = 1;
        if (V->eOne) {
          V->eActive = 1;
          continue;
        }
        for (V->eKind = BRACHA87_INITIAL; !(V->eG->owed & OWED(V->eKind)); ++V->eKind)
          ;
        V->eG->owed &= ~OWED(V->eKind);
        if (V->eCls == AC_CLS_RCV && V->eKind == BRACHA87_INITIAL && LEG_PAST(V, V->eI->num, V->eX, V->eR))
          ++V->c.legPast;
        else
          V->eActive = 1;
#ifdef AC_TEST
        if (V->test && !V->eActive)
          ++V->test->pastFirst;
#endif
        if (!V->eG->owed)
          --V->eI->gOwed;
        continue;
      }
      if (sx < V->nLive) {
        /* its next ACS instance that owes */
        while (!V->eI->oAcs[V->eI->aScan])
          if (++V->eI->aScan == N * N * (Rounds + 1))
            V->eI->aScan = 0;
        sx = V->eI->aScan;
acsNamed:
        TESTASSERT(!V->eI->acsAbandoned || V->eI->ceiling);  /* the let-go clears what it owed */
        V->eX = sx / (N * (Rounds + 1));
        V->eS = sx / (Rounds + 1) % N;
        V->eK = sx % (Rounds + 1);
        V->eCls = V->eK ? AC_CLS_ACS : AC_CLS_DIST;
        V->eR = 0;
        V->eGate = 0;
        if (V->eOne) {
          V->eActive = 1;
          continue;
        }
        for (V->eKind = BRACHA87_INITIAL; !(V->eI->oAcs[V->eI->aScan] & OWED(V->eKind)); ++V->eKind)
          ;
        V->eVal = (V->eI->oAcs[V->eI->aScan] >> OWED_VAL(V->eKind)) & 3;
        V->eI->oAcs[V->eI->aScan] &= ~OWED(V->eKind);
        if (!(V->eI->oAcs[V->eI->aScan] & OWED_KINDS)) {
          V->eI->oAcs[V->eI->aScan] = 0;
          --V->eI->aOwed;
        }
        V->eActive = 1;
        continue;
      }
passStep:
      if (V->swPhase == SW_ACS) {
        V->eI = V->sIx < V->nLive ? V->live[V->sIx] : V->kept[V->sIx - V->nLive];
        /* an agreement let go inside this pass, at the work the talk
         * yields to between its steps or its step's sends (an arrival, or
         * its subset had past the count), takes no more of the pass's
         * step: the step's sends not yet loaded go, and no sweep is asked
         * again, the let-go being where this seat stops calling the
         * library (no abandon count is given it).  At the round ceiling
         * the library abandoned itself: every action it returned is run,
         * the call returning the abandon's too, as the ABAP README says,
         * and it returns nothing after */
        if (V->eI->acsAbandoned && !V->eI->ceiling && (V->sA < V->sN || V->sMore)) {
#ifdef AC_TEST
          if (V->test)
            ++V->test->letGoStep;
#endif
          V->sA = V->sN;
          V->sMore = 0;
        }
        if (V->sMore && V->sNew) {
          /* its sweep begins, stamped on the call's clock: behind a
           * backlog the pass began long before, and the next sweep, a
           * cadence from there, would say again what this one's time
           * had only now said */
          V->sNew = 0;
#ifdef AC_TEST
          if (V->test) {
            if (V->eI->tSweeps && us - V->eI->tSweptUs < (unsigned long)BaseTickMs * 1000)
              ++V->test->sweptSoon[0];
            V->eI->tSweeps = 1;
            V->eI->tSweptUs = us;
          }
#endif
          V->eI->sweptUs = us;
          V->sweepOld = 1;
          if (!++V->eI->sweepGen)
            V->eI->sweepGen = 1;
        }
        if (V->sA < V->sN) {
          /* the step's next send */
          if (V->sActs[V->sA].act <= BKR94ACS_SEND_READY) {
            TESTASSERT(!V->eI->acsAbandoned || V->eI->ceiling);  /* the head above */
            V->eX = V->sActs[V->sA].ba;
            V->eS = V->sActs[V->sA].q;
            V->eK = V->sActs[V->sA].k;
            V->eCls = V->eK ? AC_CLS_ACS : AC_CLS_DIST;
            V->eR = 0;
            V->eGate = 0;
            V->eKind = V->sActs[V->sA].act == BKR94ACS_SEND_INITIAL ? BRACHA87_INITIAL
                  : V->sActs[V->sA].act == BKR94ACS_SEND_ECHO ? BRACHA87_ECHO : BRACHA87_READY;
            V->eVal = V->sActs[V->sA].value;
            V->eRecip = V->eKind == BRACHA87_READY;
            V->eERecip = V->eKind == BRACHA87_ECHO;
            TESTASSERT((!V->eRecip || V->sRecipOk) && (!V->eERecip || V->sERecipOk));  /* each computed first */
            V->eSweep = 1;
            V->eActive = 1;
          }
          ++V->sA;
          continue;
        }
        if (!V->sMore && V->sRows) {
          /* this pass's next agreement due, or its end, which is work as
           * a tick's is (below) */
          V->sN = V->sA = 0;
          while (++V->sIx < V->nLive && !SWEEPDUE(V, V->live[V->sIx]))
            ;
          if (V->sIx < V->nLive)
            V->sMore = V->sNew = 1;
          else {
            V->swPhase = SW_IDLE;
            V->talkWork = 1;
          }
          continue;
        }
        if (!V->sMore) {
          V->swPhase = SW_F1;
          V->sI = 0;
          V->sN = V->sA = 0;
          continue;
        }
        TESTASSERT(!V->eI->acsAbandoned || V->eI->ceiling);  /* no sweep asked past its let-go: the head above */
        V->sMore = bkr94acsSweep(V->eI->a, V->sActs, &V->sN);
        V->sA = 0;
        /* who the step's READY and ECHO re-sends go to, read before the
         * next Input: a step's re-sends are one instance's, and the
         * completing step adds only the INITIALs its turns fire
         * (bkr94acs.h), so one READY and one ECHO at most */
        V->sRecipOk = V->sERecipOk = 0;
        for (sx = 0; sx < V->sN; ++sx) {
          if (V->sActs[sx].act != BKR94ACS_SEND_READY && V->sActs[sx].act != BKR94ACS_SEND_ECHO)
            continue;
          inst = bkr94acsInstance(V->eI->a, V->sActs[sx].ba, V->sActs[sx].q, V->sActs[sx].k);
          TESTASSERT(inst);
          if (V->sActs[sx].act == BKR94ACS_SEND_READY) {
            TESTASSERT(!V->sRecipOk);
            memset(V->sRecip, 0, BITS(N));
            for (rj = 0; rj < N; ++rj)
              if (bracha87Fig1Recipient(inst, rj))
                V->sRecip[rj >> 3] |= 1 << (rj & 7);
            V->sRecipOk = 1;
          }
          if (V->sActs[sx].act == BKR94ACS_SEND_ECHO) {
            TESTASSERT(!V->sERecipOk);
            memset(V->sERecip, 0, BITS(N));
            for (rj = 0; rj < N; ++rj) {
              /* a sweep's ECHO is a re-send, owed only until the accept,
               * to every process (bracha87Fig1.h; the retry (echo, v)
               * row, bracha87Fig1.dtc) */
              TESTASSERT(bracha87Fig1EchoRecipient(inst, rj));
              V->sERecip[rj >> 3] |= 1 << (rj & 7);
            }
            V->sERecipOk = 1;
          }
        }
        I = V->eI;
        aList = V->sActs;
        aCnt = V->sN;
        acsSite = SITE_SWEEP;
        goto runAcs;
runAcsSweepDone:
        V->talkWork = 1;
        if (!V->sN)
          goto passStep;              /* it said nothing: the next at once */
        continue;
      }
      if (V->swPhase == SW_F1) {
        V->eI = V->sIx < V->nLive ? V->live[V->sIx] : V->kept[V->sIx - V->nLive];
        if (V->sA < V->sN) {
          /* a sweep returns its abandon alone, taken above, or its
           * re-sends (bracha87Fig1.h), never an accept: every arrival
           * takes each step it enables (bracha87Fig1.dtc) */
          TESTASSERT(V->sOut[V->sA] == BRACHA87_INITIAL_ALL || V->sOut[V->sA] == BRACHA87_ECHO_ALL
                     || V->sOut[V->sA] == BRACHA87_READY_ALL);
          V->eG = V->sG;
          V->eCls = V->sCls;
          V->eGate = 1;
          V->eX = V->sX;
          V->eS = V->sS;
          V->eR = V->sR;
          V->eKind = V->sOut[V->sA] == BRACHA87_INITIAL_ALL ? BRACHA87_INITIAL
                : V->sOut[V->sA] == BRACHA87_ECHO_ALL ? BRACHA87_ECHO : BRACHA87_READY;
          V->eRecip = V->eKind == BRACHA87_READY;
          V->eERecip = V->eKind == BRACHA87_ECHO;
          TESTASSERT((!V->eRecip || V->sRecipOk) && (!V->eERecip || V->sERecipOk));  /* each computed first */
          V->eSweep = 1;
          V->eActive = 1;
          ++V->sA;
          continue;
        }
        if (V->sI >= 3 * N * N) {
          /* this instance's pass is done: the next live one's, or the
           * pass's end */
          V->sN = V->sA = 0;
          if (++V->sIx < V->nLive + V->nKept) {
            V->swPhase = SW_ACS;
            V->sMore = V->sNew = V->sIx < V->nLive && SWEEPDUE(V, V->live[V->sIx]);
          } else {
            /* the pass's end is work: the position's end waits for it,
             * and a pass over stopped seats takes no step that would
             * bring the work back on its own */
            V->swPhase = SW_IDLE;
            V->talkWork = 1;
            if (us - V->lastTickUs >= (unsigned long)TickMs * 1000)
              ++V->c.passLong;
          }
          continue;
        }
        V->sG = &V->eI->leg[V->sI];
        V->sX = V->sI % (N * N) / N;
        V->sS = V->sI % N;
        V->sR = 0;
        V->sCls = V->sX == V->sS ? AC_CLS_DIST : AC_CLS_LEG;
        if (V->sI >= N * N) {
          V->sCls = AC_CLS_RCV;
          if (V->sI < 2 * N * N) {
            V->sR = V->sS;
            V->sS = V->self;
          } else
            V->sR = V->self;
        }
        ++V->sI;
        V->sN = V->sA = 0;
        if (!V->sG->f || V->eI->gone)
          goto passStep;
        /* a leg at its class's cadence, counted from its making: the
         * caller's cadence, the sweeps counted from Init
         * (bracha87Fig1.h); an exchange leg's the legs', a recover leg's
         * and X's own value broadcast alone's the tick, so none is said
         * again before what it said can have been answered.  Due its
         * cadence past its stamp, read on the pass's own, the tick that
         * started it (lastTickUs, written only between passes), so its
         * turn falls at whole passes however many of the caller's calls
         * a pass spans, and a sweep stamps the pass's.  A leg made inside
         * this pass bears its making's call, past the pass's stamp, where
         * that difference wraps and reads due: the call's clock holds it
         * its cadence from its making.  Behind a backlog a pass runs on
         * past its tick and the next starts at its end, so a sweep waits
         * from where the last one ran too, the cadence less its own
         * send: what a turn's place moves in passes that wait on
         * nothing, so there it holds none over to the next pass */
        {
          unsigned long cad;

          cad = (unsigned long)(V->sCls == AC_CLS_LEG ? LegTickMs : TickMs) * 1000;
          if (V->lastTickUs - V->sG->swept < cad || us - V->sG->swept < cad
           || us - V->sG->said < cad - (V->sCls == AC_CLS_LEG ? V->legTalkUs : V->talkUs))
            goto passStep;
#ifdef AC_TEST
          if (V->test) {
            if (V->sG->tSweeps && us - V->sG->tSweptUs < cad - (V->sCls == AC_CLS_LEG ? V->legTalkUs : V->talkUs))
              ++V->test->sweptSoon[1];
            V->sG->tSweeps = 1;
            V->sG->tSweptUs = us;
          }
#endif
          V->sG->swept = V->lastTickUs;
          V->sG->said = us;
        }
        I = V->eI;
        g = V->sG;
        fX = V->sX;
        fS = V->sS;
        if ((nout = bracha87Fig1Input(g->f, BRACHA87_SWEEP, 0, 0, 0, f1out)) == 1 && f1out[0] == BRACHA87_ABANDON) {
          /* a record's leg at its abandon count re-sends nothing more;
           * a row naming the record starts it again.  An abandoned seat
           * is silence (bracha87Fig1.h); the sweep runs only between
           * sends and once nothing is owed, so the leg owes nothing and
           * no send of it is in hand */
          TESTASSERT(!g->owed);
          ++I->legGone;
          trace(V, I->num, "leg (X=%u S=%u) abandoned at its count", fX, fS);
          nout = 0;
        }
        /* its INITIAL, and the unit beside it, to a returner past it */
        if (V->sCls == AC_CLS_RCV && LEG_PAST(V, I->num, fX, V->sR)) {
          for (sx = 0; sx < nout && f1out[sx] != BRACHA87_INITIAL_ALL; ++sx)
            ;
          if (sx < nout) {
            ++V->c.legPast;
            --nout;
            memmove(&f1out[sx], &f1out[sx + 1], (nout - sx) * sizeof (f1out[0]));
          }
        }
#ifdef AC_TEST
        if (V->test && V->sCls == AC_CLS_RCV && fX == V->self && I->num < NAMED(V, V->sR))
          for (sx = 0; sx < nout; ++sx)
            V->test->ownPast += f1out[sx] == BRACHA87_INITIAL_ALL;
#endif
        V->sN = nout;
        memcpy(V->sOut, f1out, sizeof (V->sOut));
        V->sRecipOk = V->sERecipOk = 0;
        for (sx = 0; sx < V->sN; ++sx) {
          /* by seat; a recover leg's two processes are its initiator
           * and its returner */
          if (V->sOut[sx] == BRACHA87_READY_ALL) {
            memset(V->sRecip, 0, BITS(N));
            for (rj = 0; rj < N; ++rj)
              if (V->sCls == AC_CLS_RCV ? (rj == V->sS || rj == V->sR) && bracha87Fig1Recipient(g->f, FIDX(rj, V->sS))
                                        : bracha87Fig1Recipient(g->f, rj))
                V->sRecip[rj >> 3] |= 1 << (rj & 7);
            V->sRecipOk = 1;
          }
          if (V->sOut[sx] == BRACHA87_ECHO_ALL) {
            memset(V->sERecip, 0, BITS(N));
            for (rj = 0; rj < N; ++rj)
              if (V->sCls != AC_CLS_RCV || rj == V->sS || rj == V->sR) {
                /* a re-send before the accept: every process (bracha87Fig1.h;
                 * the retry (echo, v) row, bracha87Fig1.dtc) */
                TESTASSERT(bracha87Fig1EchoRecipient(g->f, V->sCls == AC_CLS_RCV ? FIDX(rj, V->sS) : rj));
                V->sERecip[rj >> 3] |= 1 << (rj & 7);
              }
            V->sERecipOk = 1;
          }
        }
        f1site = SITE_SWEEP;
        goto runF1;
runF1SweepDone:
        V->talkWork = 1;
        if (!V->sN)
          goto passStep;
        continue;
      }
      /* no pass in hand: the value broadcast of a link launched, the
       * oldest first */
#ifdef AC_TEST
      for (sx = 0; !V->ownDue && sx < V->nLive; ++sx)
        TESTASSERT(!V->live[sx]->ownDue);
#endif
      for (sx = V->ownDue ? 0 : V->nLive; sx < V->nLive && !V->live[sx]->ownDue; ++sx)
        ;
      if (!(V->ownDue = sx < V->nLive))
        goto nextStop;
      I = V->live[sx];
      I->ownDue = 0;
      ownSite = 0;
      goto ownBroadcast;
ownBroadcastTalkDone:
      V->talkWork = 1;
    }
    /* what the talk left: its hand-backs, a step's own actions, and the
     * pass's end */
    if (V->qHead < V->qTail || V->talkWork) {
      V->talkWork = 0;
      goto work;
    }
  /* the message the talk left held, to the framer now, so the next pass
   * finds its datagrams due */
  if (V->held) {
    putSite = 1;
    goto heldPut;
  }
  return;

  /*
   * The held message to the framer, which a full table keeps held; its
   * tag is none there unsent, nor taken again, which emit asked before
   * it proved the message, and nothing is Put while it is held.  A
   * message taken ends the framer's sending its wire time later, its shards and
   * parity each at its pace.  From the talk, the talk again
   * while the framer has less than the tick's own send ahead of it --
   * the tick less what derive adds for the host's answers and the
   * path's crossings (talkUs), so the framer holds one step's send
   * whatever the path -- so the wire is still
   * busy when the caller next calls, and what is said leaves within one
   * step of being said: a pass ends on the wire, and a reply waits
   * behind no more than the tick budgets and the turns ahead of it at
   * its stop.  The talk waits on the framer, never on how often the
   * caller calls.
   */
heldPut:
#ifdef AC_TEST
  /* -O F: the framer full, as a burst on the seat's uplink leaves it */
  if (V->test && V->test->frmFull) {
    ++V->test->frmHeld;
    goto heldPutKept;
  }
  /* -8: the framer full while the send in hand is a kept assembly's whose
   * record is the retention's oldest, another kept beside it; -O H, and
   * between passes the kept assembly's send whether or not it has more
   * recipients */
  if (V->test && V->test->holdKept) {
    if ((V->test->holding = !V->test->holdOff
                            && ((V->eActive && V->heldI == V->eI)
                             || (V->test->holdIdle && V->swPhase == SW_IDLE && V->heldI && V->heldI->rx
                                 && V->heldI->rx->kept == V->heldI))
                            && V->heldI && V->heldI->rx
                            && V->heldI->rx->anchor == V->recTail && V->nKept > 1))
      goto heldPutKept;
  }
#endif
  TESTASSERT(!V->heldI || V->eGate || !V->heldI->acsAbandoned || V->heldI->ceiling);  /* the let-go drops it */
#ifdef AC_TEST
  pAnew = V->egr.c.anew;
#endif
  if ((pr = TESTCALL(V, AC_MEM_PUT, 0, -1, rsecFrmEgrPut(&V->egr, V->obuf, V->held, us)))) {
    TESTASSERT(pr != 2);                /* emit asked: none unsent, nor taken again */
    if (pr < 0)
      ++V->c.frmRefused;
    else if (pr == 1) {
      TESTASSERT(V->obuf[1] < N && V->obuf[1] != V->self);  /* emit's: another seat, self queued */
      SEATC(V, V->obuf[1]).sentBytes += V->held;
      V->tickNow[2 * V->obuf[1]] += V->held;
      V->c.saidBytes[V->putAt >> 4][V->putAt >> 2 & 3][V->putAt & 3] += V->held;
      ++V->c.said[V->putAt >> 4][V->putAt >> 2 & 3][V->putAt & 3];
#ifdef AC_TEST
      if (V->test && V->egr.c.anew != pAnew && V->putAt >> 4 == AC_SAID_SWEEP)
        ++V->test->sweptAgain[V->putAt >> 2 & 3][V->putAt & 3];
#endif
      if (V->heldI)
        ++V->heldI->puts;
      if (V->heldUnit)
        ++V->c.unitSent;
      /* of this seat's (initial, v) or its unit: the framer's till it
       * leaves (egrLeftCb, which reads the same tag) */
      if (V->heldI && AC_TAG_CLASS(V->obuf[2]) != AC_CLS_ACS && V->obuf[2 + AC_TAG_INIT] == V->self && V->obuf[2 + AC_TAG_BA] < N
       && (AC_TAG_KIND(V->obuf[2]) == BRACHA87_INITIAL
        || (AC_TAG_KIND(V->obuf[2]) == BRACHA87_BESIDE && AC_TAG_VALUE(V->obuf[2]) != AC_PART_DESC)))
#ifdef AC_TEST
        /* a hook's rename is no message of this position's (-b) */
        if (!memcmp(V->obuf + 2 + AC_TAG_NAME, V->heldI->prev, CommitSz))
#endif
        ++V->heldI->unitIn[UNIT_AT(AC_TAG_CLASS(V->obuf[2]), V->obuf[2 + AC_TAG_BA], V->obuf[1])];
      /* the message's k shards behind [addrlen][addr][tag][delay], and
       * the parity the framer gives them under its tag, each at the
       * delay.  Every message ends in its HMAC, so a shard or more; but
       * the harness's of no bytes and no proof (-b 16384), which the
       * framer carries as one empty fragment and its parity at k 1 */
      pw = (V->held - 6 - TagSz + Shard - 1) / Shard;
      TESTASSERT(pw >= 1 || (V->test && V->test->noMac));
      if (!pw)
        pw = 1;
      pw = (pw + PARITY(V->par, V->obuf[2], pw)) * GET32(V->obuf + 2 + TagSz);
      if (V->egrEndUs - us > ~0UL / 2)
        V->egrEndUs = us;
      V->egrEndUs += pw;
      V->c.saidUs[V->putAt >> 4][V->putAt >> 2 & 3][V->putAt & 3] += pw;
    }
    V->held = 0;
    V->heldUnit = 0;
  }
#ifdef AC_TEST
heldPutKept:
#endif
  if (!putSite)
    goto heldPutPassDone;
  if (!V->held && !V->quiet && (V->egrEndUs - us > ~0UL / 2 || V->egrEndUs - us < V->talkUs))
    goto work;
  return;

  /*
   * Dispatch the event in hand to its instance: a class 0 row to the
   * ACS seat; a class 1 row -- X's value broadcast -- to the ACS seat
   * too, its (initial, v) and the rest fed as they land and the unit
   * fed as BESIDE only once it passed receive's gates and its apex is
   * the v the library holds; a class 2 row to its leg through the
   * seat's own gate, the same way.  Hand-backs come here too, past the
   * wire refusals.
   */
dispatch:
  evIdx = evFrom;
  switch (evCls) {
  case AC_CLS_ACS:
    if (I->acsAbandoned) {
      ++V->c.stopped;
      if (evFrom != V->self)
        ++SEATC(V, evFrom).stopped;
      goto dispatchReturn;
    }
    /* of this seat's own broadcast not begun, the library makes nothing */
    if (!(rowF = bkr94acsInstance(I->a, evX, evS, evRound)) && !evAuth && evS == V->self)
      goto dispatchReturn;
    rowBit = 8 * RLEG_ROW + 2 * (evRound * N * N + evX * N + evS);
    rowSite = 0;
    goto rowGate;
rowGateAcs:
    ++V->c.inAcs;
    nacts = bkr94acsInput(I->a, evKind, evX, evS, evRound, evFrom, &evValue8, evAnnot, V->acts);
    aqBa = evX;
    aqQ = evS;
    aqK = evRound;
    aList = V->acts;
    aCnt = nacts;
    acsSite = SITE_DISPATCH;
    goto runAcs;
runAcsDispatchDone:
    goto dispatchReturn;
  case AC_CLS_DIST:
    fCls = AC_CLS_DIST;
    fX = fS = evX;
    g = 0;
    /* the others' echoes and readies of this seat's value broadcast,
     * its agreement gone: to the bracha87Fig1 alone it runs for it */
    TESTASSERT(evX != V->self || evKind != BRACHA87_BESIDE);  /* its BESIDE is the dealer's, this seat's,
                                                               * and nothing arrives from itself */
    if (evX == V->self && I->acsAbandoned && I->a && LEG(I, V->self, V->self).f) {
      g = &LEG(I, V->self, V->self);
      rowF = g->f;
      rowBit = 2 * (g - I->leg);
      rowSite = 1;
      goto rowGate;
rowGateAlone:
      ++V->c.inDist;
      nout = bracha87Fig1Input(g->f, evKind, evIdx, evPl, evAnnot, f1out);
      f1site = SITE_DISPATCH;
      goto runF1;
    }
    if (evKind == BRACHA87_BESIDE)
      goto unitIn;
    if (I->acsAbandoned) {
      if (!I->stepped) {
        ++V->c.stopped;
        if (evFrom != V->self)
          ++SEATC(V, evFrom).stopped;
#ifdef AC_TEST
        if (V->test)
          ++V->test->stoppedUnfolded;
#endif
      }
      goto dispatchReturn;
    }
    if (!(rowF = bkr94acsInstance(I->a, evX, evX, 0)) && !evAuth && evX == V->self)
      goto dispatchReturn;
    rowBit = 8 * RLEG_ROW + 2 * (evX * N + evX);
    rowSite = 2;
    goto rowGate;
rowGateDist:
    ++V->c.inDist;
    if (evAuth && evKind == BRACHA87_INITIAL && I->dist[evX].sign && !VALMATCH(evPl, &I->dist[evX])) {
      ++V->c.initOther;
      TESTASSERT(evFrom != V->self);    /* its own INITIAL is under its own unit's value */
      ++SEATC(V, evFrom).initOther;
      trace(V, I->num, "INITIAL of %u under another value than the held unit's", evX);
    }
    /* evFrom's echo of this seat's value broadcast: the round trip ends */
    if (evKind == BRACHA87_ECHO && evX == V->self && evFrom != V->self && V->rttOpen[evFrom]
     && V->rttNum[evFrom] == I->num) {
      V->rttOpen[evFrom] = 0;
      ++SEATC(V, evFrom).rtts;
      SEATC(V, evFrom).rttSum += us - V->rttUs[evFrom];
      if (SEATC(V, evFrom).rtts == 1 || us - V->rttUs[evFrom] < SEATC(V, evFrom).rttLeast)
        SEATC(V, evFrom).rttLeast = us - V->rttUs[evFrom];
      if (us - V->rttUs[evFrom] > SEATC(V, evFrom).rttMost)
        SEATC(V, evFrom).rttMost = us - V->rttUs[evFrom];
    }
    nacts = bkr94acsInput(I->a, evKind, evX, evX, 0, evFrom, evPl, evAnnot, V->acts);
    aqBa = aqQ = evX;
    aqK = 0;
    /* evX's value accepted here: how late, in this seat's sweeps past
     * the (n - t)th 1, whether patience still waited on it or not */
    if (evAuth && !(I->acc[evX] & 1) && bkr94acsValue(I->a, evX)) {
      I->acc[evX] |= 1;
      if (evX != V->self && I->ones >= N - MaxByz) {
        ++SEATC(V, evX).lates;
        if (V->ticks - I->nmtTick > SEATC(V, evX).lateMost)
          SEATC(V, evX).lateMost = V->ticks - I->nmtTick;
        if (us - I->nmtUs > SEATC(V, evX).lateMostUs)
          SEATC(V, evX).lateMostUs = us - I->nmtUs;
      }
    }
    aList = V->acts;
    aCnt = nacts;
    acsSite = SITE_DISPATCH;
    goto runAcs;
  default:
    /* a recover leg: this seat's to the returner, or the initiator's to
     * this seat, its two processes indexed initiator 0, returner 1 */
    if (evCls == AC_CLS_RCV) {
      g = evS == V->self ? &ROUT(I, evX, evRound) : &RIN(I, evX, evS);
      evIdx = FIDX(evFrom, evS);
    } else
      g = &LEG(I, evX, evS);
    fCls = evCls;
    fX = evX;
    fS = evS;
    /* a record's recover leg carries the member's agreed value or
     * nothing: a correct seat's leg carries it, and a fresh instance
     * must not echo another value than the first did [Bracha87 Lemma 1] */
    if (I->rx && evKind != BRACHA87_BESIDE && (!I->hasVal[evX] || memcmp(evPl, VAL(I, evX), CommitSz))) {
      ++V->c.initOther;
      TESTASSERT(evFrom != V->self);    /* a record's legs hand back only its stored value */
      ++SEATC(V, evFrom).initOther;
      goto dispatchReturn;
    }
    if (evKind == BRACHA87_BESIDE && evValue == AC_PART_DESC)
      goto descIn;
    if (evKind == BRACHA87_BESIDE)
      goto unitIn;
    /* a recover leg of S's at its abandon count, and S's INITIAL again:
     * a leg running here for it is started as at the first, where this
     * seat still waits on its position or lacks what the leg carries: at
     * a live position until it has folded and its agreement is let go,
     * for then every leg's count is what lets it leave, and a copy of an
     * INITIAL, which no seat can tell from a re-send, would hold it live
     * for good; then for a member whose assembly its record keeps.  An
     * exchange leg's abandon is final, as every instance's is */
#ifdef AC_TEST
    if (V->test && evCls == AC_CLS_RCV && evS != V->self && g->f && evKind == BRACHA87_INITIAL && evFrom == evS
     && !I->rx && (bracha87Fig1State(g->f) & BRACHA87_F1_ABANDONED)) {
      ++V->test->rcvAgain;
      V->test->rcvAgainFrom[evS >> 3] |= 1 << (evS & 7);
      if (I->stepped && I->acsAbandoned)
        ++V->test->rcvAgainLate;
      else if (I->stepped && PAST_ABANDON(V, I))
        ++V->test->rcvAgainHeld;
    }
#endif
    /* an INITIAL from a seat not its initiator went to notInitiator */
    TESTASSERT(evKind != BRACHA87_INITIAL || evFrom == evS);
    if (evCls == AC_CLS_RCV && evS != V->self && g->f && evKind == BRACHA87_INITIAL
     && (bracha87Fig1State(g->f) & BRACHA87_F1_ABANDONED)
     && (I->rx ? I->srch[evX].kept && !I->srch[evX].reported : !I->stepped || !I->acsAbandoned)) {
      if (!AUTHED()) {
#ifdef AC_TEST
        if (V->test)
          V->test->unprovedAt |= 8;
#endif
        goto dispatchReturn;
      }
#ifdef AC_TEST
      if (V->test && !I->rx)
        ++V->test->rcvAgainLive;
#endif
      TESTASSERT(!g->owed && !(V->eActive && V->eGate && V->eG == g));
#ifdef AC_TEST
      if (V->test && V->eActive)
        ++V->test->remakeInHand;
#endif
      /* the replies it owed go with it, as the keep's do: a fresh
       * machine holds no echo or ready to reply with */
      for (lgBit = 2 * (g - I->leg), lgTo = 0; lgTo < N; ++lgTo) {
        I->rDueG[lgTo] -= !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (1 << (lgBit & 7)))
                        + !!(I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] & (2 << (lgBit & 7)));
        I->rLeg[lgTo * RLEG_ROW + (lgBit >> 3)] &= ~(3 << (lgBit & 7));
      }
      free(g->f);
      memset(g, 0, sizeof (*g));
      --I->legCnt;
      --I->legGone;
    }
    if (evS != V->self && !g->f) {
      /* the initiator's INITIAL opens the leg here as its recipient:
       * ahead of this seat's own SUBSET, the leg is S's broadcast of
       * X's value all the same, and a recover leg is opened at a link
       * folded here as at one not, so its HOLDING retires it.  Any
       * other row ahead of it has nowhere to go */
      if (evKind != BRACHA87_INITIAL) {
        ++V->c.noInstance;
        TESTASSERT(evFrom != V->self);  /* a hand-back's leg stands from its queueing to its drain */
        ++SEATC(V, evFrom).noInstance;
        goto dispatchReturn;
      }
      if (!AUTHED())
        goto dispatchReturn;
      if (evCls == AC_CLS_RCV
          ? !(g->f = TESTALLOC(V, AC_MEM_ROW, 6, calloc(1, bracha87Fig1Sz(1, CommitSz - 1, 1))))
          : !(g->f = TESTALLOC(V, AC_MEM_ROW, 7, calloc(1, bracha87Fig1Sz(N - 1, CommitSz - 1, MaxByz + 1))))) {
        /* this seat's memory: the INITIAL is not taken, S's sweep
         * bringing it again */
        ++V->c.rowMem;
        goto dispatchReturn;
      }
      /* the parameters in range: n1 - 1 >= 3t (derive), S and this seat
       * below N (bracha87Fig1.h) */
      pr = evCls == AC_CLS_RCV ? bracha87Fig1Init(g->f, 1, 0, CommitSz - 1, 1, 0, 1, Abandon, 1)
                               : bracha87Fig1Init(g->f, N - 1, MaxByz, CommitSz - 1, MaxByz + 1, evS, V->self, Abandon, 1);
      TESTASSERT(!pr);
      g->swept = g->said = g->made = us;
      g->cycled = 0;
      ++I->legCnt;
      trace(V, I->num, "leg (X=%u S=%u) opened here", evX, evS);
    }
    break;
  }
  /* a unit is verified and held whether or not its leg exists here yet:
   * assembly reads it either way.  A row has nowhere to go without a
   * live instance. */
  if (!g->f) {
    ++V->c.noInstance;
    TESTASSERT(evFrom != V->self);      /* a hand-back's leg stands from its queueing to its drain */
    ++SEATC(V, evFrom).noInstance;
    goto dispatchReturn;
  }
  rowF = g->f;
  rowBit = 2 * (g - I->leg);
  rowSite = 3;
  goto rowGate;
rowGateLeg:
  ++V->c.inLeg;
  switch (evKind) {
  case BRACHA87_INITIAL:
    {
      const unsigned char *hv;        /* the held sign part's apex */
      int whole;                      /* and the shard with it */

      if (evX == V->self) {
        /* the dealer: S's unit of this seat's proposal is what this
         * seat dealt S, so what rides beside is known here and S sends
         * the INITIAL alone; BESIDE is this seat's own word, under its
         * own apex */
        hv = I->dist[V->self].apex;
        whole = 1;
      } else if (evX == evS) {
        /* a recover leg of S's own value: S's distribution's unit to
         * this seat */
        hv = I->dist[evX].sign ? I->dist[evX].apex : 0;
        whole = I->dist[evX].held;
      } else {
        hv = EXCH(I, evX, LEAF(evX, evS)).sign ? EX_APEX(&EXCH(I, evX, LEAF(evX, evS))) : 0;
        whole = EXCH(I, evX, LEAF(evX, evS)).held;
      }
      /* HOLDING on a recover leg is the unit and the description S's
       * recover legs carry: the description held too */
      if (evCls == AC_CLS_RCV && !I->dHeld[evS])
        whole = 0;
      TESTASSERT(!whole || hv);         /* a part is held only with its sign part; the
                                         * published build's guard below keeps the read */
      if (g->fed != FED_NONE) {
        /* a re-send: S has not heard this seat's HOLDING.  The library
         * records nothing of it and replies its echo to S; and what
         * rode beside it, whole here since the first was fed alone -- a
         * recover leg's description held off another of S's legs -- is
         * fed now, the one thing here a re-send moves.  An exchange leg
         * is whole at its unit and INITIAL, each feeding BESIDE where it
         * finds the other under its v */
        TESTASSERT(evCls == AC_CLS_RCV || !whole || g->fed == FED_BOTH || !hv || memcmp(hv, g->v, CommitSz));
        if (whole && g->fed != FED_BOTH && hv && !memcmp(hv, g->v, CommitSz) && !AUTHED()) {
#ifdef AC_TEST
          if (V->test)
            V->test->unprovedAt |= 1;
#endif
          goto dispatchReturn;
        }
        nout = bracha87Fig1Input(g->f, BRACHA87_INITIAL, evIdx, evPl, 0, f1out);
        if (whole && g->fed != FED_BOTH && hv && !memcmp(hv, g->v, CommitSz)) {
          g->fed = FED_BOTH;
          nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, evIdx, 0, 0, f1out);
        }
        f1site = SITE_DISPATCH;
        goto runF1;
      }
      if (hv && memcmp(hv, evPl, CommitSz)) {
        /* fed all the same: the instance keeps the first (initial, v)
         * and what is validated is validated against it; the held part
         * is then not S's unit of this value, and S's part under it
         * replaces it when it lands */
        ++V->c.initOther;
        TESTASSERT(evFrom != V->self);  /* never a hand-back: no leg INITIAL is handed back */
        ++SEATC(V, evFrom).initOther;
        trace(V, I->num, "INITIAL of leg X=%u S=%u under another value than the held sign part's", evX, evS);
        whole = 0;
      }
      memcpy(g->v, evPl, CommitSz);
      g->fed = FED_INITIAL;
#ifdef AC_TEST
      if (V->test && V->test->seen && evName && evCls == AC_CLS_RCV)
        V->test->seen(V->test->ctx, evName, evS, evX, 1);
#endif
      nout = bracha87Fig1Input(g->f, BRACHA87_INITIAL, evIdx, evPl, 0, f1out);
      if (whole) {
        g->fed = FED_BOTH;
        nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, evIdx, 0, 0, f1out);
        trace(V, I->num, "leg X=%u S=%u: INITIAL fed, and the held unit beside it", evX, evS);
      }
      f1site = SITE_DISPATCH;
      goto runF1;
    }
  default:
    nout = bracha87Fig1Input(g->f, evKind, evIdx, evPl, evAnnot, f1out);
    f1site = SITE_DISPATCH;
    goto runF1;
  }

  /*
   * A row at the machine it names, rowF, and what that machine would do
   * with it.  Nothing, if it holds the row, and it says so from the tag
   * alone: the first (initial, v) stands, and a sender of echo or ready
   * is counted once, so that a copy differs from anything else its
   * sender could say under this tag only where it would record nothing
   * anyway.  Refused unread, then, but for one thing: it may be its
   * sender's word that it has not heard, whose reply is owed.  So a copy
   * that would be replied to passes on to the machine, unproved, which
   * records nothing and returns the reply, once a tick a row (copyBudget):
   * the reply is this seat's own word, already its sender's to hear, so
   * there is nothing to prove and a copy can only make it say that again.
   * An (initial, v) under another value is no copy of what is held: a
   * counted discard.  Anything else moves the machine and proves itself first.
   */
rowGate:
  if (!evAuth && rowF && bracha87Fig1Duplicate(rowF, evKind, evIdx, evAnnot)) {
    /* a machine at its abandon runs nothing, and has no reply to give */
    if (bracha87Fig1State(rowF) & BRACHA87_F1_ABANDONED) {
      ++V->c.copy;
      goto dispatchReturn;
    }
    cv0 = evKind == BRACHA87_INITIAL ? bracha87Fig1Value(rowF, BRACHA87_INITIAL_ALL) : 0;
    if (cv0 && memcmp(cv0, evCls == AC_CLS_ACS ? &evValue8 : evPl, evCls == AC_CLS_ACS ? 1 : CommitSz)) {
      ++V->c.initOther;
      ++SEATC(V, evFrom).initOther;
      goto dispatchReturn;
    }
    ++V->c.copy;
    ++SEATC(V, evFrom).resent;
    if (evKind == BRACHA87_INITIAL)
      ++V->c.dupInitial;
    if (evKind == BRACHA87_ECHO || (evKind == BRACHA87_READY && (evAnnot & BRACHA87_ANN_RECEIVED))
     || !copyBudget(V, I, evFrom, rowBit + (evKind == BRACHA87_READY)))
      goto dispatchReturn;
  } else if (!AUTHED())
    goto dispatchReturn;
  switch (rowSite) {
  case 0:  goto rowGateAcs;
  case 1:  goto rowGateAlone;
  case 2:  goto rowGateDist;
  default: goto rowGateLeg;
  }

  /*
   * After the ACS seat took a class 1 row, or a unit of X was held: the
   * unit is fed beside X's (initial, v) once both are here under one
   * value, and X's accept, Q(X) = 1 inside the library, is noted.
   */
distAfter:
  if (!I->dist[evX].fedBeside && I->dist[evX].held && !I->acsAbandoned && I->a
   && (inst0 = bkr94acsInstance(I->a, evX, evX, 0))
   && (cv0 = bracha87Fig1Value(inst0, BRACHA87_INITIAL_ALL))
   && VALMATCH(cv0, &I->dist[evX])) {
    I->dist[evX].fedBeside = 1;
    trace(V, I->num, "dist X=%u: the held unit fed beside the INITIAL", evX);
    nacts = bkr94acsInput(I->a, BRACHA87_BESIDE, evX, evX, 0, evX, 0, 0, V->acts);
    aqBa = aqQ = evX;
    aqK = 0;
    aList = V->acts;
    aCnt = nacts;
    acsSite = SITE_BESIDE;
    goto runAcs;
runAcsBesideDone:
    ;
  }
  if (!I->dist[evX].accepted && I->a && (cv0 = bkr94acsValue(I->a, evX))) {
    I->dist[evX].accepted = 1;
    memcpy(VAL(I, evX), cv0, CommitSz);
    I->hasVal[evX] = 1;
    if (I->haveSubset)
      I->subsetDue = V->subsetDue = 1; /* the leg (X, self)'s other condition, met after SUBSET */
    trace(V, I->num, "accepted %u's value %02x%02x..", evX, cv0[0], cv0[1]);
  }
  goto dispatchReturn;

  /*
   * A part of a unit lands: of X's own to this seat (class 1) or of S's
   * exchange unit of X (class 2).  The sign part: the value from what
   * it carries -- the signed header, the successor key, nothing --
   * first, ahead of the proof and the gates: a part of the held apex is
   * a duplicate (its sender has not yet recorded this seat's echo or
   * ready), neither proved nor re-verified; a second apex not under the
   * value it must have -- the agreed one, else the (initial, v) held --
   * under either of X's roots, or any with a part held and no (initial,
   * v), is a counted discard, before the proof and the gates; the rest
   * proves itself, runs every gate and is then held against
   * the (initial, v) the instance holds: not under it, refused, a part
   * held or not; under it, it replaces a part held under another apex;
   * with no v held yet, refused and the first held sign part kept.  The
   * data part: gated under the held sign part's root by the proof it
   * carried, or stashed unjudged until that part lands; none belongs
   * beside a rotation or a noop.  Held, what the kind needs, the unit
   * is fed beside the INITIAL this seat fed under the same v.
   */
unitIn:
  {
    pl = evPl;
    shOwn = 0;
    d = &I->dist[evX];
    e = 0;
    /* the unit's form: X's own to this seat, at this seat's leaf in the
     * DIST domain -- on X's value broadcast, or on X's recover leg of
     * its own value -- or S's exchange unit of X, at S's leaf in the
     * EXCH domain */
    uDist = fCls == AC_CLS_DIST || (fCls == AC_CLS_RCV && evX == evS);
    if (fCls == AC_CLS_DIST) {
      ++V->c.inDunit;
      fromS[0] = 0;
    } else {
      ++V->c.inXunit;
      sprintf(fromS, " from %u", evS);
    }
    if (uDist) {
      leaf = LEAF(evX, V->self);
      heldApex = d->sign ? d->apex : 0;
      stash = &d->stash;
      stashLen = &d->stashLen;
    } else {
      leaf = LEAF(evX, evS);
      e = &EXCH(I, evX, leaf);
      heldApex = e->sign ? EX_APEX(e) : 0;
      stash = &e->stash;
      stashLen = &e->stashLen;
    }
    if (evValue == AC_PART_DATA) {
      /* the framer takes no message past PartMax and its proof, and a
       * data part is ShardMax at most */
      TESTASSERT(evLen <= ShardMax);
      if (evLen < 1
       || (heldApex && (uDist ? d->kind : e->kind))) {
        ++V->c.unitBad[AC_UNIT_LEN];
        ++SEATC(V, evFrom).unitBad[AC_UNIT_LEN];
#ifdef AC_TEST
        if (V->test && evLen >= 1)
          ++V->test->dataBeside;
#endif
        trace(V, I->num, "shard of %u%s refused: %s", evX, fromS,
              evLen < 1 ? "length" : "none rides beside a rotation or a noop");
        goto dispatchReturn;
      }
      if (!heldApex) {
        /* ahead of its sign part: the first is stashed, judged when the
         * sign part lands; a second is not kept */
        if (*stash) {
          if (*stashLen == evLen && !memcmp(*stash, pl, evLen)) {
            if (fCls == AC_CLS_DIST)
              ++V->c.dupDunit;
            else
              ++V->c.dupXunit;
            ++V->c.copy;
            ++SEATC(V, evFrom).resent;
          } else {
            ++V->c.shardOther;
            ++SEATC(V, evFrom).shardOther;
          }
          goto dispatchReturn;
        }
        if (!AUTHED())
          goto dispatchReturn;
        if (!(*stash = TESTALLOC(V, AC_MEM_UNIT, 2, malloc(evLen)))) {
          ++V->c.unitBad[AC_UNIT_MEM];
          goto dispatchReturn;
        }
        memcpy(*stash, pl, evLen);
        *stashLen = evLen;
        ++V->c.shardAhead;
        if (uDist && I->rx)
          I->lateAt = V->ticks;
        trace(V, I->num, "shard of %u%s held ahead of its sign part", evX, fromS);
        goto dispatchReturn;
      }
      if (uDist ? d->held && d->shardLen == evLen && !memcmp(d->shard, pl, evLen)
                           : e->held && e->shardLen == evLen && !memcmp(EX_SHARD(e), pl, evLen))
        goto dupPart;
#ifdef AC_TEST
      /* a data part unlike the one held, by its class and whether its
       * length or its bytes differ */
      if (V->test && (uDist ? d->held : e->held))
        ++V->test->unlikeHeld[!uDist][(uDist ? d->shardLen : e->shardLen) == evLen];
#endif
      if (!AUTHED())
        goto dispatchReturn;
      sh = pl;
      shl = evLen;
      goto shardGate;
    }
    rc = AC_UNIT_OK;
    if (!SHAPE_OK(evLen) || ((evEnd = SHAPE_END(evLen)) && pl[evLen - 1] != END_MARK))
      rc = AC_UNIT_LEN;
    else if (mlsEgSz(SignH, pl + SHAPE_SIG(evLen), SigLen) != SigLen
          || !(po = mlsEgOf(SignH, pl + SHAPE_SIG(evLen), SigLen)))
      rc = AC_UNIT_SIG;
    else {
      --po;
      /* a part of the held apex: the value from what the shape carries
       * -- nothing for a noop, the successor key for a rotation, the
       * signed header for a payload -- under the root the held part was
       * signed under */
      if (heldApex) {
        const unsigned char *hk;

        hk = (uDist ? d->underNext : e->underNext) ? ROOTNEXT(I, evX) : ROOT(I, evX);
        if (TESTCALL(V, AC_MEM_UNIT, 12, -1, SHAPE_APEX(hk, po, pl, evLen, evEnd, apex)))
          rc = AC_UNIT_MEM;
        else if (!memcmp(heldApex, apex, CommitSz))
          goto dupPart;
      }
      whichRoot = 2;
      /* a part the gates below would refuse for its value alone is
       * refused before its signature is checked: its value, under
       * either of X's roots, not the one it must be -- the value
       * accepted for X here, else the (initial, v) held -- or any part
       * at all with one held and no (initial, v) to judge them by.
       * It costs this seat a hash, not a signature */
      if (!rc) {
        const unsigned char *want;
        const unsigned char *tgt;
        const unsigned char *hk;
        unsigned int ri;

        if (fCls == AC_CLS_DIST)
          want = I->a && (inst0 = bkr94acsInstance(I->a, evX, evX, 0)) ? bracha87Fig1Value(inst0, BRACHA87_INITIAL_ALL) : 0;
        else
          want = g->fed != FED_NONE ? g->v : 0;
        tgt = I->hasVal[evX] ? VAL(I, evX) : want;
        for (ri = 0; tgt && ri < 2 && (hk = !ri ? ROOT(I, evX) : I->hasNext[evX] ? ROOTNEXT(I, evX) : 0); ++ri)
          if (TESTCALL(V, AC_MEM_UNIT, 13, -1, SHAPE_APEX(hk, po, pl, evLen, evEnd, apex))) {
            rc = AC_UNIT_MEM;
            break;
          } else if (!memcmp(apex, tgt, CommitSz)) {
            tgt = 0;
            whichRoot = ri;
          }
        if (!rc && (tgt || (heldApex && !want))) {
          ++V->c.partOther;
          ++SEATC(V, evFrom).partOther;
          trace(V, I->num, "%s of %u%s refused unchecked: %s", fCls == AC_CLS_DIST ? "unit" : "exchange unit",
                evX, fromS, tgt ? "not under the value it must have" : "a second apex with no (initial, v) held");
          goto dispatchReturn;
        }
      }
      /* the signer's high water (below) refuses from the offset, which the
       * signature's structure gives unverified, and at the slot it stands at
       * from the value, a hash, so where it refuses under each root the part
       * could be under -- the one its value matched just above, where this
       * seat holds a value to match -- its signature, code points and proofs
       * are not paid to come to the same refusal, however often it comes */
      if (!rc && V->hwSet[evX] && I->num >= V->hwPos[evX]) {
        const unsigned char *hk;
        unsigned int gen;
        unsigned int ri;
        int other;

        other = 0;
        /* hk: the root tried, 0 once none is left: a break leaves it set */
        for (ri = whichRoot == 2 ? 0 : whichRoot;
             (hk = ri >= (whichRoot == 2 ? 2 : whichRoot + 1) ? 0
                 : !ri ? ROOT(I, evX) : I->hasNext[evX] ? ROOTNEXT(I, evX) : 0); ++ri) {
          gen = I->gen[evX] + ri;
          if (gen > V->hwGen[evX] || (gen == V->hwGen[evX] && po > V->hwOff[evX]))
            break;
          if (gen == V->hwGen[evX] && po == V->hwOff[evX]) {
            if (TESTCALL(V, AC_MEM_UNIT, 14, -1, SHAPE_APEX(hk, po, pl, evLen, evEnd, apex))) {
              rc = AC_UNIT_MEM;
              break;
            }
            if (!memcmp(HWAPEX(V, evX), apex, CommitSz))
              break;
            other = 1;
          }
        }
        if (!rc && !hk) {
          if (other) {
            ++V->c.slotReused;
            ++SEATC(V, evX).slotReused;
          } else {
            ++V->c.offsetReplay;
            ++SEATC(V, evX).offsetReplay;
          }
          trace(V, I->num, "%s of %u%s refused unchecked: at or below the signer's high water",
                fCls == AC_CLS_DIST ? "unit" : "exchange unit", evX, fromS);
          goto dispatchReturn;
        }
      }
      if (!rc) {
        if (!AUTHED())
          goto dispatchReturn;
        kI = I;
        kJ = evFrom;
        kSite = 1;
        goto keyWalk;
keyWalkUnitDone:
        rc = unitCheck(V, ROOT(I, evX), I->hasNext[evX] ? ROOTNEXT(I, evX) : 0, leaf,
                       uDist ? DOM_DIST : DOM_EXCH, kIkm, pl, evLen, &tmp);
        wipe(kIkm, sizeof (kIkm));
      }
    }
    /* the signer's offset high water, read here and never raised here:
     * it moves only at a fold, on SUBSET inclusion.  A position's tag
     * names the link before it, so this seat judges a position's parts
     * only once it has folded every position before it, and the high
     * water read here is the same function of the chain at every
     * correct seat.  A verified part above it, or with none set, is not
     * judged by it; the same value at it is the same signing again;
     * another value at it, or anything below it, is refused at or past
     * the position that last confirmed it, where at an older position it
     * is that position's part arriving late.  Most of that was refused
     * above, unverified; here is what hung on which root signed it */
    replay = 0;
    if (!rc && V->hwSet[evX]) {
      unsigned int gen;

      gen = I->gen[evX] + tmp.underNext;
      if (gen == V->hwGen[evX] && tmp.off == V->hwOff[evX]) {
        if (memcmp(HWAPEX(V, evX), tmp.apex, CommitSz)) {
          ++V->c.slotReused;
          ++SEATC(V, evX).slotReused;
          trace(V, I->num, "%u's slot %u of context %u signed another value", evX, tmp.off, gen);
          replay = I->num >= V->hwPos[evX];
        }
      } else if ((gen < V->hwGen[evX] || (gen == V->hwGen[evX] && tmp.off < V->hwOff[evX]))
              && I->num >= V->hwPos[evX]) {
        ++V->c.offsetReplay;
        ++SEATC(V, evX).offsetReplay;
        replay = 1;
      }
    }
    /* once this seat has accepted X's value, that value alone judges a
     * unit of X: under it the unit is held, whatever (initial, v) this
     * seat holds, and exchanged, since under unbounded latency any valid
     * unit may be the only piece that can form T at another seat; under
     * another it is refused.  Before that, the first verified sign part
     * is held -- and a second verified one under the (initial, v) the
     * instance holds replaces a held one under another apex: the caller
     * validates what rode beside against the v the instance holds
     * (bracha87Fig1.h), so the part under that v is the unit, and a
     * first-held rule would let a faulty X lock this seat out with one
     * stray sign part.  With no v held yet, or neither under it, the
     * first stays and the second is refused, since nothing can be
     * judged.  A second rotation of a context whose successor the book
     * has installed is refused from the book, which moved at an
     * agreement */
    og = 0;
    book = 0;
    if (!rc && !replay && I->hasVal[evX] && !VALMATCH(VAL(I, evX), &tmp)) {
      og = 1;
#ifdef AC_TEST
      if (V->test)
        ++V->test->valOther;
#endif
    }
    if (!rc && !replay && !og && tmp.kind == AC_ROTATION && !tmp.underNext && I->hasNext[evX]
     && memcmp(ROOTNEXT(I, evX), tmp.succ, SignSz)) {
      book = 1;
#ifdef AC_TEST
      if (V->test)
        ++V->test->booked;
#endif
    }
    stray = 0;
    if (!rc && !replay && !og && !book) {
      const unsigned char *want;

      if (I->hasVal[evX])
        want = VAL(I, evX);             /* the part is under it: past og */
      else if (fCls == AC_CLS_DIST)
        want = I->a && (inst0 = bkr94acsInstance(I->a, evX, evX, 0)) ? bracha87Fig1Value(inst0, BRACHA87_INITIAL_ALL) : 0;
      else
        want = g->fed != FED_NONE ? g->v : 0;
      if (want && memcmp(want, tmp.apex, CommitSz))
        stray = 1;                      /* not the (initial, v) held: refused, a part held or not */
      else if (want && heldApex && memcmp(want, heldApex, CommitSz)) {
        ++V->c.signReplaced;
        ++SEATC(V, evX).signReplaced;
        trace(V, I->num, "sign part of %u%s under the held (initial, v) replaces one under another apex", evX, fromS);
#ifdef AC_TEST
        if (V->test && (uDist ? d->off : e->off) == tmp.off)
          ++V->test->offReplaced;
#endif
        if (uDist) {
          wipe(d->unit, MVAL_LEN);
          free(d->sig);
          free(d->shard);
          free(d->stash);
          d->sig = d->shard = d->stash = 0;
          d->stashLen = 0;
          d->sign = d->held = 0;
        } else {
#ifdef AC_TEST
          if (V->test)
            ++V->test->legReplaced;
#endif
          wipe(e->unit, MVAL_LEN);
          free(e->buf);
          free(e->stash);
          e->buf = e->stash = 0;
          e->stashLen = 0;
          e->sign = e->held = 0;
        }
        heldApex = 0;
      }
    }
    if (rc || replay || og || book || stray || heldApex) {
      if (replay)
        ++V->c.hwLate;
      if (rc) {
        ++V->c.unitBad[rc];
        if (rc != AC_UNIT_MEM)          /* this seat's memory: no name's count */
          ++SEATC(V, evFrom).unitBad[rc];
#ifdef AC_TEST
        /* of them, the signature's structure's: unitCheck is reached
         * only past it */
        if (V->test && rc == AC_UNIT_SIG && (mlsEgSz(SignH, pl + SHAPE_SIG(evLen), SigLen) != SigLen
                                             || !mlsEgOf(SignH, pl + SHAPE_SIG(evLen), SigLen)))
          ++V->test->sigShape;
#endif
      } else if (!replay) {
        ++V->c.secondApex;
        /* a verified part of X not under the (initial, v) held: on a leg,
         * exchange or recover, counted under the carrier, whose INITIAL it
         * disagrees with; else under the signer */
        if (stray && (fCls == AC_CLS_LEG || fCls == AC_CLS_RCV))
          ++SEATC(V, evFrom).initOther;
        else
          ++SEATC(V, evX).secondApex;
      }
      trace(V, I->num, "%s of %u%s refused: %s", fCls == AC_CLS_DIST ? "unit" : "exchange unit",
            evX, fromS,
            rc == AC_UNIT_LEN ? "length" : rc == AC_UNIT_SIG ? "signature" : rc == AC_UNIT_SSS ? "sssMk leaf"
            : rc == AC_UNIT_MEM ? "this seat's memory, not judged"
            : replay ? "a slot at or below the signer's high water" : og ? "not the accepted value"
            : book ? "a second rotation of a context with a successor installed"
            : stray ? "not the (initial, v) held" : "a second apex");
      wipe(tmp.unit, MVAL_LEN);
      wipe(&tmp.scp, sizeof (tmp.scp));
      wipe(&tmp.ocp, sizeof (tmp.ocp));
      goto dispatchReturn;
    }
    if (uDist) {
      if (!(d->sig = TESTALLOC(V, AC_MEM_UNIT, 3, malloc(SigLen)))) {
        ++V->c.unitBad[AC_UNIT_MEM];
        wipe(tmp.unit, MVAL_LEN);
        wipe(&tmp.scp, sizeof (tmp.scp));
        wipe(&tmp.ocp, sizeof (tmp.ocp));
        goto dispatchReturn;
      }
      sigp = pl + SHAPE_SIG(evLen);
      memcpy(d->sig, sigp, SigLen);
      d->off = tmp.off;
      memcpy(d->apex, tmp.apex, CommitSz);
      memcpy(d->succ, tmp.succ, SignSz);
      memcpy(d->origHash, tmp.origHash, CommitSz);
      memcpy(d->sssRoot, tmp.sssRoot, CommitSz);
      memcpy(d->rsecRoot, tmp.rsecRoot, CommitSz);
      memcpy(d->unit, tmp.unit, MVAL_LEN);
      memcpy(d->sssProof, tmp.sssProof, PfSz);
      memcpy(d->rsecProof, tmp.rsecProof, PfSz);
      d->scp = tmp.scp;
      d->ocp = tmp.ocp;
      d->underNext = tmp.underNext;
      d->kind = tmp.kind;
      d->end = tmp.end;
      d->sign = 1;
    } else {
      if (!(e->buf = TESTALLOC(V, AC_MEM_UNIT, 4, malloc(CommitSz + EX_HDR)))) {
        ++V->c.unitBad[AC_UNIT_MEM];
        wipe(tmp.unit, MVAL_LEN);
        wipe(&tmp.scp, sizeof (tmp.scp));
        wipe(&tmp.ocp, sizeof (tmp.ocp));
        goto dispatchReturn;
      }
      memcpy(EX_APEX(e), tmp.apex, CommitSz);
      if (tmp.kind == AC_ROTATION) {
        memset(EX_SUCC(e), 0, EX_HDR);
        memcpy(EX_SUCC(e), tmp.succ, SignSz);
      } else {
        memcpy(EX_ORIG(e), tmp.origHash, CommitSz);
        memcpy(EX_SSS(e), tmp.sssRoot, CommitSz);
        memcpy(EX_RSEC(e), tmp.rsecRoot, CommitSz);
      }
      e->off = tmp.off;
      memcpy(e->unit, tmp.unit, MVAL_LEN);
      memcpy(e->rsecProof, tmp.rsecProof, PfSz);
      e->scp = tmp.scp;
      e->ocp = tmp.ocp;
      e->underNext = tmp.underNext;
      e->kind = tmp.kind;
      e->end = tmp.end;
      e->sign = 1;
    }
    LOOK(V, I);                         /* a sign part is all the fold needs of a member */
    wipe(tmp.unit, MVAL_LEN);
    wipe(&tmp.scp, sizeof (tmp.scp));
    wipe(&tmp.ocp, sizeof (tmp.ocp));
    if (tmp.kind) {
      /* whole at the sign part; a shard stashed ahead of it belongs to
       * nothing */
      if (*stash) {
        ++V->c.unitBad[AC_UNIT_LEN];
        ++SEATC(V, evFrom).unitBad[AC_UNIT_LEN];
        trace(V, I->num, "shard of %u%s refused: none rides beside a rotation or a noop", evX, fromS);
        free(*stash);
        *stash = 0;
        *stashLen = 0;
      }
      if (uDist)
        d->held = 1;
      else
        e->held = 1;
      goto unitHeld;
    }
    if (uDist && I->rx)
      I->lateAt = V->ticks;
    trace(V, I->num, "sign part of %u%s held (offset %u)%s", evX, fromS, tmp.off,
          *stash ? ", the stashed shard to its gate" : "");
    if (!*stash)
      goto dispatchReturn;
    sh = shOwn = *stash;
    shl = *stashLen;
    *stash = 0;
    *stashLen = 0;

    /* the shard under the held sign part's root, by the proof it
     * carried, at the shard's own length */
  shardGate:
    if (!(vf = TESTALLOC(V, AC_MEM_UNIT, 5, malloc(rsecMkVfSz(CommitH))))
     || !(p = TESTCALL(V, AC_MEM_UNIT, 11, 0, rsecMkExtract(&RsecPlug, sh, shl, leaf, N - 1,
                            uDist ? d->rsecProof : e->rsecProof, vf)))) {
      /* this seat's memory, not the sender's: the work area, or the
       * hash allocator in the extractor, whose arguments are this
       * seat's and well formed, the shard's length checked on arrival;
       * not held, so its sender's sweep brings it again */
      free(vf);
      ++V->c.unitBad[AC_UNIT_MEM];
      trace(V, I->num, "shard of %u%s refused: this seat's memory, not judged", evX, fromS);
      free(shOwn);
      goto dispatchReturn;
    }
    if (memcmp(p, uDist ? d->rsecRoot : EX_RSEC(e), CommitSz))
      p = 0;
    free(vf);
    if (!p) {
      ++V->c.unitBad[AC_UNIT_RSEC];
      ++SEATC(V, evFrom).unitBad[AC_UNIT_RSEC];
      trace(V, I->num, "shard of %u%s refused: rsecMk leaf", evX, fromS);
      free(shOwn);
      goto dispatchReturn;
    }
    if (uDist) {
      if (!shOwn) {
        if (!(shOwn = TESTALLOC(V, AC_MEM_UNIT, 6, malloc(shl)))) {
          ++V->c.unitBad[AC_UNIT_MEM];
          goto dispatchReturn;
        }
        memcpy(shOwn, sh, shl);
      }
      free(d->shard);
      d->shard = shOwn;
      d->shardLen = shl;
      d->held = 1;
    } else {
      unsigned char *grown;

      if (!(grown = TESTALLOC(V, AC_MEM_UNIT, 7, realloc(e->buf, CommitSz + EX_HDR + shl)))) {
        ++V->c.unitBad[AC_UNIT_MEM];
        free(shOwn);
        goto dispatchReturn;
      }
      e->buf = grown;
      memcpy(EX_SHARD(e), sh, shl);
      e->shardLen = shl;
      e->held = 1;
      free(shOwn);
    }

    /* the unit is whole here */
  unitHeld:
    I->asmDue[evX] = 1;
    LOOK(V, I);
    /* under a record, its member reported or not: the record takes it, however
     * late, since no one can say which seat's later failures make it the one a
     * returner needs; a recover leg will carry it, and each seat's word that it
     * was owed nothing is of less than this seat now holds */
    if (uDist && I->rx) {
      I->recDue = 1;
      ++V->c.lateUnit;
      if (fCls == AC_CLS_DIST)
        ++V->c.lateDist;
      for (i = 0; i < BITS(N) && !I->rx->done[i]; ++i)
        ;
      if (i < BITS(N))
        ++V->c.lateWord;
      memset(I->rx->done, 0, BITS(N));
      memset(I->rx->done + 2 * BITS(N), 0, BITS(N));
    }
    /* X's unit landing after SUBSET is the leg (X, self)'s condition
     * met then: the exchange's launch runs again, for what it now holds
     * [Bracha87 Section 3: "including those received at previous
     * steps"] */
    if (uDist && I->haveSubset)
      I->subsetDue = V->subsetDue = 1;
#ifdef AC_TEST
    /* -f 13: held under the value accepted, another (initial, v) held */
    if (uDist && V->test && fCls == AC_CLS_DIST && I->hasVal[evX] && I->a && (inst0 = bkr94acsInstance(I->a, evX, evX, 0))
     && (cv0 = bracha87Fig1Value(inst0, BRACHA87_INITIAL_ALL)) && !VALMATCH(cv0, d))
      ++V->test->heldOther;
#endif
    if (uDist)
      trace(V, I->num, "unit of %u held (offset %u)", evX, d->off);
    else
      trace(V, I->num, "exchange unit of %u from %u held (offset %u)", evX, evS, e->off);
#ifdef AC_TEST
    if (V->test && V->test->seen && evName)
      V->test->seen(V->test->ctx, evName, uDist ? evX : evS, evX, 2);
#endif
    uAp = uDist ? d->apex : EX_APEX(e);
    uS = uDist ? evX : evS;
    uIdx = evIdx;
    uNext = 0;
    uOwn = uDist;
    if (fCls == AC_CLS_DIST)
      goto unitFed;
    goto unitFeed;

    /* a re-send of a part held: its sender has not heard this seat's
     * HOLDING.  With the unit whole and fed, fed as BESIDE again where
     * it was fed before: the library records nothing of it and replies
     * its echo, a copy's reply as a row's (copyBudget) */
  dupPart:
    ++V->c.copy;
    ++SEATC(V, evFrom).resent;
    if (fCls == AC_CLS_DIST) {
      ++V->c.dupDunit;
      if (I->a && d->held && I->dist[evX].fedBeside && !I->acsAbandoned
       && copyBudget(V, I, evFrom, 8 * RLEG_ROW + 2 * (evX * N + evX))) {
        nacts = bkr94acsInput(I->a, BRACHA87_BESIDE, evX, evX, 0, evFrom, 0, 0, V->acts);
        aqBa = aqQ = evX;
        aqK = 0;
        aList = V->acts;
        aCnt = nacts;
        acsSite = SITE_DISPATCH;
        goto runAcs;
      }
    } else {
      ++V->c.dupXunit;
      /* fed again, or fed now where a recover leg became whole since its
       * INITIAL was fed alone: S's description held off another of S's
       * legs.  An exchange leg is whole at its unit and INITIAL, each
       * feeding BESIDE where it finds the other under its v */
      TESTASSERT(fCls == AC_CLS_RCV || !e->held || g->fed != FED_INITIAL || memcmp(g->v, EX_APEX(e), CommitSz));
      if ((uDist ? d->held : e->held) && g->fed != FED_NONE
       && (g->fed == FED_BOTH
        || (fCls == AC_CLS_RCV && I->dHeld[evS] && !memcmp(g->v, uDist ? d->apex : EX_APEX(e), CommitSz)))) {
        if (g->fed == FED_BOTH ? !copyBudget(V, I, evFrom, 2 * (g - I->leg)) : !AUTHED()) {
#ifdef AC_TEST
          if (V->test && g->fed != FED_BOTH)
            V->test->unprovedAt |= 2;
#endif
          goto dispatchReturn;
        }
        g->fed = FED_BOTH;
        nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, evIdx, 0, 0, f1out);
        f1site = SITE_DISPATCH;
        goto runF1;
      }
#ifdef AC_TEST
      else if (V->test && fCls == AC_CLS_RCV && g->fed == FED_INITIAL && I->dHeld[evS] && (uDist ? d->held : e->held))
        ++V->test->legUnderOther;
#endif
    }
  }
  goto dispatchReturn;

  /*
   * A recover leg's description lands, the third part beside S's unit:
   * S's word on what the position decided, the subset's bitmap and
   * every member's agreed value in seat order, the same bytes beside
   * every recover leg S initiates.  It passes when it is whole -- no
   * seat past n, at least n - t members, a value each -- and agrees
   * with what this seat holds itself: its subset where it has one, and
   * every member's value where it accepted one [Bracha87 Theorem 1: a
   * correct seat's value is accepted alike or not at all], from its
   * agreement, whose value broadcasts answer whether or not it reached
   * its subset (bkr94acs.h).  One description per S is held, by its
   * hash, so whatever comes after it from S moves nothing and is taken
   * for a re-send unread.  At a position this seat has
   * no subset of, T of them held alike from distinct seats are
   * DISCOVER: the description is the subset its agreement would reach,
   * and the subset and the values are taken as SUBSET gives them.
   * Agreed is not true, so the count: at most t seats are faulty and T
   * > t, so one of the T is a correct seat's, and a correct seat
   * describes only what its agreement decided, the same at every
   * correct seat; the description rides beside a recover leg and is no
   * Figure 1 value, so the count is of distinct senders, the in-tag
   * sender its proof verified (the ABAP README on trust).
   * HOLDING on a recover leg is its unit and this description held, so
   * a returner says it only once it has both, and S re-sends both until
   * it does.  S holding no unit to carry says it alone, with no leg here
   * (g->f 0), and it counts the same: S folded the position.
   */
descIn:
  {
    const unsigned char *pl;
    const unsigned char *own;
    unsigned int m;
    unsigned int c;

    /* a re-send: S has not heard this seat's HOLDING, and where the leg
     * is fed the library replies its echo to S, a copy's reply as a row's
     * (copyBudget); where it is not, it may be whole now */
    if (I->dHeld[evS]) {
      ++V->c.copy;
      ++SEATC(V, evFrom).resent;
      if (g->fed == FED_BOTH) {
        if (!copyBudget(V, I, evFrom, 2 * (g - I->leg)))
          goto dispatchReturn;
        nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, evIdx, 0, 0, f1out);
        f1site = SITE_DISPATCH;
        goto runF1;
      }
      goto descBeside;
    }
    if ((N & 7) && evPl[BITS(N) - 1] >> (N & 7)) {
      dWhy = 0;
      goto descRefused;
    }
    for (m = c = 0; m < N; ++m)
      if (BKR94ACS_BIT_TST(evPl, m))
        ++c;
    if (c < N - MaxByz || evLen != BITS(N) + c * CommitSz) {
      dWhy = 1;
      goto descRefused;
    }
    if (I->haveSubset && memcmp(evPl, I->subset, BITS(N))) {
      dWhy = 2;
      goto descRefused;
    }
    for (pl = evPl + BITS(N), m = 0; m < N; ++m) {
      if (!BKR94ACS_BIT_TST(evPl, m))
        continue;
      own = I->hasVal[m] ? VAL(I, m) : m == V->self ? I->own->apex : bkr94acsValue(I->a, m);
      if (own && memcmp(own, pl, CommitSz)) {
        dWhy = 3;
        goto descRefused;
      }
      pl += CommitSz;
    }
    if (!AUTHED())
      goto dispatchReturn;
    if (TESTCALL(V, AC_MEM_ROW, 8, -1, hashBuf(S, evPl, evLen, dh)))
      goto dispatchReturn;              /* this seat's memory: not judged, S re-sends it */
    memcpy(I->dHash + evS * CommitSz, dh, CommitSz);
    I->dHeld[evS] = 1;
#ifdef AC_TEST
    if (V->test && V->test->seen && evName)
      V->test->seen(V->test->ctx, evName, evS, 0, 4);
#endif
    trace(V, I->num, "description of %u held, %u members, %02x%02x..", evS, c, dh[0], dh[1]);
    if (!I->haveSubset) {
      for (m = c = 0; m < N; ++m)
        if (I->dHeld[m] && !memcmp(I->dHash + m * CommitSz, dh, CommitSz))
          ++c;
      if (c >= Threshold) {
        memcpy(I->subset, evPl, BITS(N));
        for (I->subsetCnt = 0, pl = evPl + BITS(N), m = 0; m < N; ++m) {
          if (!BKR94ACS_BIT_TST(I->subset, m))
            continue;
          ++I->subsetCnt;
          memcpy(VAL(I, m), pl, CommitSz);
          I->hasVal[m] = 1;
          I->asmDue[m] = 1;
          pl += CommitSz;
        }
        I->haveSubset = 1;
        I->subsetDue = V->subsetDue = 1;
        LOOK(V, I);
        V->letGo = V->sweepOld = 1;
        I->subsetTick = V->ticks;
        I->recovered = 1;
        ++V->c.recovered;
        trace(V, I->num, "DISCOVER: SUBSET (%u/%u) from %u seats' descriptions alike", I->subsetCnt, N, c);
      }
    }
    /* this leg's BESIDE, its unit whole under its v and the description
     * now held */
  descBeside:
    /* a recover leg is fed its INITIAL as it opens, and its BESIDE only
     * once its description is held, which the way here takes first */
    TESTASSERT(!g->f || g->fed == FED_INITIAL);
    if (g->fed == FED_INITIAL
     && (evX == evS ? I->dist[evX].held && VALMATCH(g->v, &I->dist[evX])
                    : EXCH(I, evX, LEAF(evX, evS)).held && VALMATCHX(g->v, &EXCH(I, evX, LEAF(evX, evS))))) {
      if (!AUTHED()) {
#ifdef AC_TEST
        if (V->test)
          V->test->unprovedAt |= 4;
#endif
        goto dispatchReturn;
      }
      g->fed = FED_BOTH;
      nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, evIdx, 0, 0, f1out);
      f1site = SITE_DISPATCH;
      goto runF1;
    }
  }
  goto dispatchReturn;

descRefused:
  ++V->c.rcvRefused;
  ++SEATC(V, evS).rcvRefused;
#ifdef AC_TEST
  if (V->test)
    V->test->descAt |= 1U << dWhy;
#endif
  trace(V, I->num, "description of %u refused: %s", evS,
        dWhy == 0 ? "bits past n" : dWhy == 1 ? "its length" : dWhy == 2 ? "another subset" : "a member's value");
  goto dispatchReturn;

dispatchReturn:
  switch (dispatchSite) {
  case SITE_ARRIVAL: goto arrivalDone;
  default: goto handbackDone;
  }

  /*
   * Run the actions of the leg g (X = fX, initiator fS): ACCEPT is
   * noted; a step's ECHO or READY is marked owed for the talk to say;
   * a reply is owed to the arrival's sender, self where the event was
   * this seat's own.
   */
runF1:
  for (ra = 0; ra < nout; ++ra) {
    unsigned char act;

    act = f1out[ra];
    if (act == BRACHA87_ACCEPT) {
      trace(V, I->num, "leg (X=%u S=%u) accepted", fX, fS);
      continue;
    }
    if (act == BRACHA87_ECHO_REPLY || act == BRACHA87_READY_REPLY) {
      rpIx = g - I->leg;
      rpGate = 1;
      rpKind = act == BRACHA87_ECHO_REPLY ? BRACHA87_ECHO : BRACHA87_READY;
      rpVal = 0;
      TESTASSERT(f1site == SITE_DISPATCH || f1site == SITE_UNIT);  /* a new machine's INITIAL, BESIDE: steps;
                                                                    * a sweep returns no reply */
      rpTo = evFrom;
      rpSite = 1;
      goto replyAdd;
runF1Replied:
      continue;
    }
    if (act == BRACHA87_READY_ANSWER) {
      rpIx = g - I->leg;
      rpGate = 1;
      rpKind = BRACHA87_READY;
      rpVal = 0;
      rpF = g->f;
      rpSite = 3;
      rpTo = 0;
      goto answerNext;
runF1Answered:
      continue;
    }
    /* a step's send is owed; a sweep step's re-sends are the pass's */
    if (f1site == SITE_SWEEP)
      continue;
    if (!g->owed) {
      ++I->gOwed;
      OWES(V, I);
    }
    g->owed |= OWED(act == BRACHA87_ECHO_ALL ? BRACHA87_ECHO : BRACHA87_READY);
  }
  /* an exchange leg's cycle, its making to the event after which every
   * seat has answered all this seat would re-send it (legCycMost):
   * no step's send owed, accepted, so no ECHO re-send
   * (bracha87Fig1EchoRecipient), every process recorded as having
   * accepted, so no READY re-send (bracha87Fig1Recipient), and at its
   * initiator every process recorded as holding the INITIAL, so no
   * INITIAL re-send (bracha87Fig1Holder), each recorded for good.  Read
   * on every arrival and hand-back, never on a sweep, which records
   * none of it */
  if (f1site != SITE_SWEEP && !(g->cycled & 1) && !g->owed && (bracha87Fig1State(g->f) & BRACHA87_F1_ACCEPTED)) {
    unsigned int gi;
    unsigned int p;

    gi = g - I->leg;
    if (gi < N * N && gi / N != gi % N) {
      for (p = 0; p < N && !bracha87Fig1Recipient(g->f, p)
                  && (!(bracha87Fig1State(g->f) & BRACHA87_F1_INITIATOR) || bracha87Fig1Holder(g->f, p)); ++p)
        ;
      if (p == N) {
        g->cycled |= 1;
        ++V->c.legCycs;
        V->c.legCycSum += us - g->made;
        if (us - g->made > V->c.legCycMost)
          V->c.legCycMost = us - g->made;
      }
    }
  }
  /* its end (legEnds), no time of it taken: the same, but nothing asked
   * of a seat that has named a later position, which may never have had
   * the INITIAL, its re-send there stopped (OWED_PAST), and so never
   * answer; nor the accept, where every other seat has.  A sweep reads
   * it too: a seat's naming is no input to the leg.  One past its count
   * has none: it was let go with a seat's answer still owed */
  if (!(g->cycled & 2) && !g->owed && !(bracha87Fig1State(g->f) & BRACHA87_F1_ABANDONED)) {
    unsigned int gi;
    unsigned int p;
    unsigned int at;

    gi = g - I->leg;
    if (gi < N * N && gi / N != gi % N) {
      for (at = p = 0; p < N; ++p)
        if (p != V->self && I->num >= NAMED(V, p)) {
          at = 1;
          if (bracha87Fig1Recipient(g->f, p)
           || ((bracha87Fig1State(g->f) & BRACHA87_F1_INITIATOR) && !bracha87Fig1Holder(g->f, p)))
            break;
        }
      if (p == N && (!at || (bracha87Fig1State(g->f) & BRACHA87_F1_ACCEPTED))) {
        g->cycled |= 2;
        ++V->c.legEnds;
      }
    }
  }
  switch (f1site) {
  case SITE_LAUNCH:   goto launchLegDone;
  case SITE_RCV:      goto rcvLegDone;
  case SITE_SWEEP:    goto runF1SweepDone;
  case SITE_OWN:      goto ownAloneDone;
  case SITE_UNIT:     goto unitFed;
  default:            goto dispatchReturn;
  }

  /*
   * A unit whole here is one unit, whichever leg naming it brought it,
   * and each machine holding (initial, v) under its v takes it as
   * BESIDE: X's own unit to this seat is X's recover leg (X, X)'s and
   * the ACS's broadcast of X's; S's exchange unit of X is the exchange
   * leg (X, S)'s and S's recover leg (X, S)'s; a recover leg's once S's
   * description is held.  The arrival's leg first, then the other, then
   * the ACS's
   */
unitFeed:
  if (g->fed == FED_INITIAL && (fCls != AC_CLS_RCV || I->dHeld[uS]) && !memcmp(g->v, uAp, CommitSz)) {
    g->fed = FED_BOTH;
    nout = bracha87Fig1Input(g->f, BRACHA87_BESIDE, uIdx, 0, 0, f1out);
    f1site = SITE_UNIT;
    goto runF1;
  }
unitFed:
  TESTASSERT(uS != V->self);            /* the unit's initiator is its sender, never this seat */
  if (!uNext++ && (uOwn ? fCls != AC_CLS_RCV : evX != uS)) {
    if (fCls == AC_CLS_RCV) {
      g = &LEG(I, evX, uS);
      fCls = AC_CLS_LEG;
      uIdx = uS;
    } else {
      g = &RIN(I, evX, uS);
      fCls = AC_CLS_RCV;
      uIdx = 0;
    }
    fX = evX;
    fS = uS;
    goto unitFeed;
  }
  if (uOwn)
    goto distAfter;
  goto dispatchReturn;

  /*
   * Run the ACS seat's actions: DECIDED is noted; SUBSET makes the legs
   * due; ABANDON, the round ceiling, is noted; a step's INITIAL, ECHO
   * or READY is marked owed, under its BA value (none at round 0), for
   * the talk to say; a reply is owed to the arrival's sender: the from
   * the seat was fed.
   */
runAcs:
  for (ra = 0; ra < aCnt; ++ra) {
    const struct bkr94acsAct *act;
    unsigned int oi;

    act = &aList[ra];
    switch (act->act) {
    case BKR94ACS_DECIDED:
      I->round[act->ba] = act->k;
      /* the (n - t)th 1: from here this seat waits its patience on the
       * values not yet accepted */
      if (act->value && ++I->ones == N - MaxByz) {
        I->nmtTick = V->ticks;
        I->nmtUs = us;
      }
      trace(V, I->num, "BA[%u] decided %u at round %u%s", act->ba, act->value, act->k,
            act->ba == V->self && !act->value ? " (own message excluded)" : "");
      continue;
    case BKR94ACS_SUBSET:
      /* the agreement here ran to its SUBSET: its length, whether or
       * not a DISCOVER came first */
      if (!I->acsSubset) {
        I->acsSubset = 1;
        if (V->ticks - I->launchTick > V->c.subsetMost)
          V->c.subsetMost = V->ticks - I->launchTick;
      }
      if (I->haveSubset) {
        trace(V, I->num, "SUBSET at sweep %u, after a DISCOVER", bkr94acsSweeps(I->a));
        continue;                       /* DISCOVER came first: the same subset */
      }
      memcpy(I->subset, bkr94acsSubSet(I->a), BITS(N));
      for (I->subsetCnt = 0, rj = 0; rj < N; ++rj) {
        const unsigned char *ap;

        if (BKR94ACS_BIT_TST(I->subset, rj))
          ++I->subsetCnt;
        /* every value accepted here, the members' among them: the
         * instance's from here on */
        if ((ap = bkr94acsValue(I->a, rj))) {
          memcpy(VAL(I, rj), ap, CommitSz);
          I->hasVal[rj] = 1;
        }
      }
      I->haveSubset = 1;
      I->subsetDue = V->subsetDue = 1;
      LOOK(V, I);
      V->letGo = V->sweepOld = 1;
      /* a value broadcast still waiting is for no member: it goes again
       * at the next launch */
      I->ownDue = 0;
      I->subsetTick = V->ticks;
      for (rj = 0; rj < N; ++rj)        /* the members' parts held so far: now acted on */
        if (BKR94ACS_BIT_TST(I->subset, rj))
          I->asmDue[rj] = 1;
      if (V->cb->trace) {
        char line[16 * AC_SEATS];
        int n;

        n = 0;
        for (rj = 0; rj < N; ++rj)
          if (BKR94ACS_BIT_TST(I->subset, rj))
            n += sprintf(line + n, " %u", rj);
        trace(V, I->num, "SUBSET (%u/%u) at sweep %u:%s", I->subsetCnt, N, bkr94acsSweeps(I->a), line);
      }
      continue;
    case BKR94ACS_ABANDON:
      /* given no count, the library abandons only at the round ceiling,
       * an agreement undecided past it, so never after its SUBSET, which
       * needs every BA decided (ABAP's test_acsShadow checks both) */
      TESTASSERT(!I->acsSubset);
      I->acsAbandoned = 1;
      I->ceiling = 1;
      V->sweepOld = 1;
      if (!I->haveSubset)
        ++V->c.noSubset;
      trace(V, I->num, "ACS seat abandoned at the round ceiling%s",
            I->haveSubset ? " without its SUBSET, the subset DISCOVERed" : " without a subset");
      continue;
    case BKR94ACS_REPLY_ECHO:
    case BKR94ACS_REPLY_READY:
      rpIx = (act->ba * N + act->q) * (Rounds + 1) + act->k;
      rpGate = 0;
      rpKind = act->act == BKR94ACS_REPLY_ECHO ? BRACHA87_ECHO : BRACHA87_READY;
      rpVal = act->value;
      TESTASSERT(acsSite != SITE_LAUNCH);  /* a launch's broadcast meets a new instance: a step, no reply */
      rpTo = acsSite == SITE_BESIDE ? evX : evFrom;
      rpSite = 0;
      goto replyAdd;
runAcsReplied:
      continue;
    case BKR94ACS_ANSWER_READY:
      rpIx = (act->ba * N + act->q) * (Rounds + 1) + act->k;
      rpGate = 0;
      rpKind = BRACHA87_READY;
      rpVal = act->value;
      rpF = bkr94acsInstance(I->a, act->ba, act->q, act->k);
      rpSite = 2;
      rpTo = 0;
      goto answerNext;
runAcsAnswered:
      continue;
    default:
      break;
    }
    /* this seat's entry in a member's agreement: 1 on its value, 0 past
     * patience; a re-send says the same */
    if (act->act == BKR94ACS_SEND_INITIAL && act->k == 1 && act->value == BKR94ACS_V1)
      I->entered[act->ba] = 1;
    /* patience ran out on a member: the first 0 entered, its re-sends
     * aside */
    if (act->act == BKR94ACS_SEND_INITIAL && act->k == 1 && act->value == BKR94ACS_V0 && act->ba != V->self
     && !(I->acc[act->ba] & 2)) {
      I->acc[act->ba] |= 2;
      ++SEATC(V, act->ba).zeros;
    }
    oi = (act->ba * N + act->q) * (Rounds + 1) + act->k;
    /* a step's send is owed, under its value; a sweep step's re-sends
     * are the pass's */
    if (acsSite == SITE_SWEEP)
      continue;
    if (!I->oAcs[oi]) {
      ++I->aOwed;
      OWES(V, I);
    }
    I->oAcs[oi] = (I->oAcs[oi] & ~(3 << OWED_VAL(act->act))) | OWED(act->act)
             | (act->value << OWED_VAL(act->act));
  }
  /*
   * The agreement's cycle (agreeCycMost): its launch to the input after
   * which a sweep step of its ACS seat would re-send nothing, the step
   * being each instance's bracha87Fig1 sweep (bkr94acs.c): its INITIAL
   * at its initiator while a process is not recorded as holding it, its
   * ECHO from its echo until its accept, its READY from its ready while
   * a process is not recorded as having accepted.  An instance comes to
   * owe only by a first send, which the seat returns as a SEND_* action
   * naming it, from an input, its broadcast or a sweep's turns, and stops
   * only by what an input to that instance records; so the instances
   * named here and the one the input fed are the only ones whose answer
   * can have moved, and aQ keeps every other's.  An input that takes
   * the count to 0 is the cycle so far: a later turn can owe again, and
   * the next such input replaces it.  Nothing once the seat is let go
   */
  if (I->aQ && !I->acsAbandoned) {
    unsigned int qa;
    unsigned int qn;
    unsigned int qi;
    unsigned int qb;
    unsigned int qq;
    unsigned int qk;
    unsigned int st;
    unsigned int p;
    const struct bracha87Fig1 *qf;
    int owes;

    for (qn = I->aQn, qa = 0; qa <= aCnt; ++qa) {
      if (qa < aCnt) {
        if (aList[qa].act > BKR94ACS_SEND_READY)
          continue;
        qb = aList[qa].ba;
        qq = aList[qa].q;
        qk = aList[qa].k;
      } else if (acsSite == SITE_SWEEP || aqBa >= N)
        break;
      else {
        qb = aqBa;
        qq = aqQ;
        qk = aqK;
      }
      owes = 0;
      if ((qf = bkr94acsInstance(I->a, qb, qq, qk))) {
        st = bracha87Fig1State(qf);
        owes = (st & BRACHA87_F1_ECHOED) && !(st & BRACHA87_F1_ACCEPTED);
        for (p = 0; !owes && p < N; ++p)
          owes = ((st & BRACHA87_F1_RDSENT) && bracha87Fig1Recipient(qf, p))
              || ((st & BRACHA87_F1_INITIATOR) && !bracha87Fig1Holder(qf, p));
      }
      qi = (qb * N + qq) * (Rounds + 1) + qk;
      if (owes && !(I->aQ[qi >> 3] & (1 << (qi & 7)))) {
        I->aQ[qi >> 3] |= 1 << (qi & 7);
        /* the round two before's stands while it is owed */
        if (qk < 3 || !(I->aQ[(qi - 2) >> 3] & (1 << ((qi - 2) & 7))))
          I->rowUs[2 * (qb * N + qq) + (qk & 1)] = us;
        ++I->aQn;
      } else if (!owes && (I->aQ[qi >> 3] & (1 << (qi & 7)))) {
        I->aQ[qi >> 3] &= ~(1 << (qi & 7));
        if (qk && us - I->rowUs[2 * (qb * N + qq) + (qk & 1)] > I->rowCyc[qk])
          I->rowCyc[qk] = us - I->rowUs[2 * (qb * N + qq) + (qk & 1)];
        --I->aQn;
      }
    }
    /* the subset had and nothing owed: of its rounds the quickest, each
     * as long as its slowest broadcast, the others held up by what rode
     * beside some value, at this seat or another */
    if (I->acsSubset && !I->aQn && !I->rowCyc[0]) {
      unsigned long least;

      for (least = 0, qk = 1; qk <= Rounds; ++qk)
        if (I->rowCyc[qk] && (!least || I->rowCyc[qk] < least))
          least = I->rowCyc[qk];
      I->rowCyc[0] = 1;
      if (least > V->c.rowCycMost)
        V->c.rowCycMost = least;
    }
    if (acsSite != SITE_SWEEP && qn && !I->aQn) {
      if (!I->aQd) {
        I->aQd = 1;
        ++V->c.agreeCycs;
      } else
        V->c.agreeCycSum -= I->aQUs;
      I->aQUs = us - I->launchUs;
      V->c.agreeCycSum += I->aQUs;
      if (I->aQUs > V->c.agreeCycMost)
        V->c.agreeCycMost = I->aQUs;
    }
    /* its end (agreeEnds), no time of it taken: its own subset had, and
     * nothing owed, or every other seat past the position, one of which
     * may have lost what is not said to it again (OWED_PAST) and so keep
     * a left-out value's broadcast from its accept, here or at another
     * seat */
    if (!I->aQe && I->acsSubset) {
      for (p = 0; p < N && (p == V->self || I->num < NAMED(V, p)); ++p)
        ;
      if (!I->aQn || p == N) {
        I->aQe = 1;
        ++V->c.agreeEnds;
      }
    }
  }
  switch (acsSite) {
  case SITE_SWEEP:    goto runAcsSweepDone;
  case SITE_LAUNCH:   goto runAcsLaunchDone;
  case SITE_BESIDE:   goto runAcsBesideDone;
  default:            if (evCls == AC_CLS_DIST) goto distAfter; else goto runAcsDispatchDone;
  }

  /*
   * A reply owed: a bit in the row of the seat it is owed to, so the
   * same row owed to the same seat already is owed once, and all one
   * seat can be owed is bounded by the rows it can name, however fast
   * it sends.  A record's machines have no ACS seat to reply from.
   */
replyAdd:
  if (rpGate) {
    rb = 2 * rpIx + rpKind - BRACHA87_ECHO;
    if (!(I->rLeg[rpTo * RLEG_ROW + (rb >> 3)] & (1 << (rb & 7)))) {
      I->rLeg[rpTo * RLEG_ROW + (rb >> 3)] |= 1 << (rb & 7);
      if (!I->rDueG[rpTo]++ || rb < I->rAtG[rpTo])
        I->rAtG[rpTo] = rb;
      REPLIES(V, I, rpTo);
    }
  } else {
    TESTASSERT(I->rAcs);                /* made with I->a at the launch, gone together at the keep */
    RAVAL(I)[rpIx] = (RAVAL(I)[rpIx] & ~(3 << 2 * (rpKind - BRACHA87_ECHO))) | rpVal << 2 * (rpKind - BRACHA87_ECHO);
    rb = 2 * (rpIx % (Rounds + 1) * N * N + rpIx / (Rounds + 1)) + rpKind - BRACHA87_ECHO;
    if (!(I->rAcs[rpTo * RACS_ROW + (rb >> 3)] & (1 << (rb & 7)))) {
      I->rAcs[rpTo * RACS_ROW + (rb >> 3)] |= 1 << (rb & 7);
      if (!I->rDueA[rpTo]++ || rb < I->rAtA[rpTo])
        I->rAtA[rpTo] = rb;
      REPLIES(V, I, rpTo);
    }
  }
  switch (rpSite) {
  case 0:  goto runAcsReplied;
  case 1:  goto runF1Replied;
  default: ++rpTo; goto answerNext;
  }

  /*
   * The answer at an accept: its ready owed to each seat whose ready
   * the instance holds, this seat's own by hand-back.
   */
answerNext:
  while (rpTo < N && !bracha87Fig1ReadySender(rpF, rpTo))
    ++rpTo;
  if (rpTo < N)
    goto replyAdd;
  switch (rpSite) {
  case 2:  goto runAcsAnswered;
  default: goto runF1Answered;
  }

  /*
   * Room at the retention's head for a record of recLen bytes: where
   * the retention ends it wraps, and the oldest records in the way are
   * let go, the floor stepping over each link they minted and the masks
   * under the key before each step unrecoverable here from then on --
   * the second window ends at the tail.  A copy in the way gives up its
   * bytes alone: its position's place in the order was its first.
   */
recRoom:
  for (;;) {
    recNeed = V->recHead + recLen <= Retention ? recLen : Retention - V->recHead;
    while (V->recCount && V->recTail >= V->recHead && V->recTail < V->recHead + recNeed) {
      unsigned long tl;
      unsigned char *r;

      r = V->rec + V->recTail;
      tl = GET32(r + REC_LEN);
      if (!r[REC_COPY]) {
        memcpy(kInfo, r + REC_LINK, CommitSz);
        kInfo[CommitSz] = DOM_RAT;
        for (i = 0; i < N; ++i) {
          Kdf->hkdf(FLOORIKM(V, i), PSK_MASK_SIZE, kInfo, CommitSz + 1, kNk, PSK_MASK_SIZE);
          memcpy(FLOORIKM(V, i), kNk, PSK_MASK_SIZE);
        }
        wipe(kNk, sizeof (kNk));
        trace(V, GET32(r + REC_NUM), "let go: the retention's tail");
        V->cb->released(V->cb->ctx, GET32(r + REC_NUM), V->ticks);
        kn.k0 = r[REC_NAME];        /* out of the tree by name, while the name is there */
        kn.key = r + REC_NAME + 1;
        kn.seq = 0;
        tn = tLow(&V->recName, &kn);
        TESTASSERT(tn && !tCmp(&V->recName, &kn, tn));  /* named from its write until here */
        {
          struct inst *k;
          unsigned int dt;

          for (dt = 0; dt < N; ++dt)
            if (V->descTo[dt] == tn->own) {
              V->descTo[dt] = 0;
#ifdef AC_TEST
              if (V->test)
                ++V->test->descGone;
#endif
            }
          if (V->recNew == tn->own)
            V->recNew = 0;          /* room for a newer one, which takes its place */
          tDel(&V->recName, tn);    /* by its node: rx may be another record's */
          /* its kept assembly, every member reported: the launch gate
           * holds a seat at a member unreported, so its record is the
           * newest and needs no room; nothing more lands, and its
           * machines go */
          if ((k = ((struct recIx *)tn->own)->kept)) {
#ifdef AC_TEST
            for (dt = 0; dt < N; ++dt)
              TESTASSERT(!BKR94ACS_BIT_TST(k->subset, dt) || dt == V->self || k->srch[dt].reported);
#endif
            k->rx = 0;
            k->recDue = 0;              /* no copy of a record let go */
            k->gone = 1;
            wipe(k->kc, N * PSK_MASK_SIZE);  /* the floor steps over its key */
            memset(k->kcOk, 0, N);
          }
          free(tn->own);
        }
        ++V->c.released;
      }
      wipe(r, tl);           /* the shares among it */
      V->c.retainedBytes -= tl;
      if (!--V->recCount) {
        V->recTail = V->recHead = 0;
        V->c.retained = 0;
        break;
      }
      V->c.retained = V->recCount;
      V->recTail += tl;
      if (V->recTail > Retention - REC_HDR || !GET32(V->rec + V->recTail + REC_LEN))
        V->recTail = 0;
    }
    if (V->recHead + recLen <= Retention)
      break;
    if (Retention - V->recHead >= REC_HDR)
      PUT32(V->rec + V->recHead + REC_LEN, 0);   /* the retention wraps here */
    V->recHead = 0;
  }
  switch (recSite) {
  case 0:   goto recRoomDone;
  default:  goto recCopyRoomDone;
  }

  /*
   * The mask key of the position kI with seat kJ, into kIkm.  A live
   * one's: the current step, the oldest live position's key, walked
   * forward by HKDF(key, link || 'R') over the link of every older live
   * position, in the window's order: each folded before the next
   * launched under its link.  An older one that holds its own is that
   * walk as far as itself, so the walk starts at the nearest that does.
   * One whose assembly a record keeps: the
   * floor, over the records before it.
   * Either walk gives the dealt key stepped over every link before the
   * position, so once it reached the position over links all minted it
   * is the position's for good: held in the position's kc, wiped when
   * the position or its record is let go, and the walk not run again.
   * The user wipes kIkm.
   */
keyWalk:
  if (kI->kcOk[kJ]) {
    memcpy(kIkm, kI->kc + kJ * PSK_MASK_SIZE, PSK_MASK_SIZE);
    goto keyWalked;
  }
  if (kI->rx) {
    /* machines or an assembly its record keeps: the floor, walked over
     * the links of the records before its first, copies passed over */
    memcpy(kIkm, FLOORIKM(V, kJ), PSK_MASK_SIZE);
    for (ko = V->recTail;; ko += GET32(V->rec + ko + REC_LEN)) {
      if (ko > Retention - REC_HDR || !GET32(V->rec + ko + REC_LEN))
        ko = 0;
      TESTASSERT(GET32(V->rec + ko + REC_LEN));
      if (ko == kI->rx->anchor)
        break;
      if (!V->rec[ko + REC_COPY]) {
        memcpy(kInfo, V->rec + ko + REC_LINK, CommitSz);
        kInfo[CommitSz] = DOM_RAT;
        Kdf->hkdf(kIkm, PSK_MASK_SIZE, kInfo, CommitSz + 1, kNk, PSK_MASK_SIZE);
        memcpy(kIkm, kNk, PSK_MASK_SIZE);
      }
    }
  } else {
    for (kw = kI->num - LIVE_NUM(V, 0); kw && !V->live[kw - 1]->kcOk[kJ]; --kw)
      ;
    if (kw) {
      --kw;
      memcpy(kIkm, V->live[kw]->kc + kJ * PSK_MASK_SIZE, PSK_MASK_SIZE);
    } else
      memcpy(kIkm, CURIKM(V, kJ), PSK_MASK_SIZE);
    for (; V->live[kw] != kI; ++kw) {
      TESTASSERT(kw + 1 < V->nLive && V->live[kw]->stepped);
      memcpy(kInfo, V->live[kw]->link, CommitSz);
      kInfo[CommitSz] = DOM_RAT;
      Kdf->hkdf(kIkm, PSK_MASK_SIZE, kInfo, CommitSz + 1, kNk, PSK_MASK_SIZE);
      memcpy(kIkm, kNk, PSK_MASK_SIZE);
    }
#ifdef AC_TEST
    {
      unsigned char all[PSK_MASK_SIZE];

      memcpy(all, CURIKM(V, kJ), PSK_MASK_SIZE);
      for (kw = 0; V->live[kw] != kI; ++kw) {
        memcpy(kInfo, V->live[kw]->link, CommitSz);
        kInfo[CommitSz] = DOM_RAT;
        Kdf->hkdf(all, PSK_MASK_SIZE, kInfo, CommitSz + 1, kNk, PSK_MASK_SIZE);
        memcpy(all, kNk, PSK_MASK_SIZE);
      }
      TESTASSERT(!memcmp(all, kIkm, PSK_MASK_SIZE));
      wipe(all, sizeof (all));
    }
#endif
  }
  wipe(kNk, sizeof (kNk));
  /* every link before the position stepped: its key with kJ is that
   * walk from here on, held until the position is let go */
  memcpy(kI->kc + kJ * PSK_MASK_SIZE, kIkm, PSK_MASK_SIZE);
  kI->kcOk[kJ] = 1;
keyWalked:
  switch (kSite) {
  case 0:  goto keyWalkTalkDone;
  default: goto keyWalkUnitDone;
  }
}

/*
 * What the construction fixes from the physics and the configuration
 * the caller gave: the threshold, the signature and proof sizes, the
 * unit and shard bounds, the longest message a proposal admits, the
 * framer's shard, the tick, the patience and the round ceiling.  The
 * public acDerive derives every one of them; the test build's
 * acTestDerive lets a knob stand where one is set, and both run this.
 * 0, or -1 with the reason on nothing: the caller's parameters do not
 * make a seat.
 */
void acFree(struct ac *);

static int
derive(
  struct acPar *S
 ,unsigned char *par
){
  mlsHsh_t pl;
  mlsCtx_t v;
  const unsigned char *pp;
  struct sf tickU;
  struct sf legU;
  unsigned long train;
  unsigned long trainL;
  unsigned int tick0;
  unsigned int row0;
  unsigned int leg0;
  unsigned int kMax;
  unsigned int signMax;               /* the longest sign part */
  int tickSat;
  int legSat;

  /* a zero takes the default: the datagram 1232 bytes (IPv6's least
   * MTU less its headers), 16 MiB of retention, 4 signings a context */
  if (!DgramMax)
    DgramMax = 1232;
  if (!Retention)
    Retention = 16UL << 20;
  if (!MlsS)
    MlsS = 2;
  /* the round ceiling is the byte's: 85 phases of three rounds, 1..255.
   * The coin is each seat's own, so an agreement whose inputs a
   * scheduler split ends a phase only when the honest coins agree by
   * chance, which is good enough for the byte once 2t / sqrt(n - t) is
   * 1.5 or under with n + t odd (the count is whole: an even n + t
   * needs one coin more), n above about 1.8 t^2 + t; the ceiling is
   * paid in seats, never in phases, and the chain report's round is
   * where a deployment reads whether its (n, t) sit there */
  if (!Rounds)
    Rounds = 3 * DEF_PHASES;
  /* the configuration and the suites as ac.h states them: the commit
   * and sign roles a power-of-two width, h its exponent, the kdf role
   * any width, none past AC_HASH_MAX, each with the functions this seat
   * calls, the kdf role's keyed HMAC some bytes, AC_SEATS of them within
   * what an unsigned int counts */
  if (N < 3 || N > AC_SEATS || MaxByz > (N - 1) / 3 || S->self >= N || !BwLimit || S->lossPct >= 100
   || MlsS > 8 || Rounds > 255
   || !Commit || !Commit->alloc || !Commit->tsize || !Commit->init || !Commit->update || !Commit->final
   || !Commit->h || Commit->h >= 8 * sizeof (Commit->size) || Commit->size != 1U << Commit->h
   || Commit->size > AC_HASH_MAX
   || !Sign || !Sign->alloc || !Sign->tsize || !Sign->init || !Sign->update || !Sign->final
   || !Sign->h || Sign->h >= 8 * sizeof (Sign->size) || Sign->size != 1U << Sign->h || Sign->size > AC_HASH_MAX
   || !Kdf || !Kdf->ktsize || !Kdf->kinit || !Kdf->khmac || !Kdf->hkdf || !Kdf->size
   || Kdf->size > AC_HASH_MAX || !Kdf->ktsize() || Kdf->ktsize() > (unsigned int)-1 / AC_SEATS)
    return (-1);
  /* a test's pacing of 0, which leaves a send no wire time to reckon
   * the framer by, or past the four bytes the framer takes it in, which
   * the tick's products hold too */
  if (!ShardDelayUs || ShardDelayUs / 65536 > 65535)
    return (-1);
  Threshold = MaxByz > 1 ? MaxByz + 1 : 2;      /* T > t and T > 1 */
  CommitSz = Commit->size;
  CommitH = Commit->h;
  SignSz = Sign->size;
  SignH = Sign->h;
  KdfSz = Kdf->size;
  KdfMax = 255 * KdfSz;
  HmacSz = KdfSz;
  pl.a = Sign->alloc;
  pl.i = Sign->init;
  pl.u = Sign->update;
  pl.f = Sign->final;
  pl.d = free;
  pl.h = SignH;
  v.h = &pl;
  v.r = 0;
  v.s = MlsS;
  /* h at most 6 and mlsS at most 8: each size in range (mls.h); N - 1
   * in 2..255 leaves, both proofs log2 levels of h, at most PROOF_MAX */
  SigLen = mlsSgSz(&v);
  TESTASSERT(SigLen && mlsPrSz(&v) && mlsWaSz(&v));
  PfSz = sssMkPfSz(CommitH, N - 1);
  TESTASSERT(PfSz && PfSz == rsecMkPfSz(CommitH, N - 1) && PfSz <= PROOF_MAX);
  /* the longest message any seat makes or takes, alike at every seat,
   * from the datagram and the parity, which every seat derives alike:
   * the most of the framer's shards k whose parity, and every fewer
   * shards' parity, leaves k + m within the 256 the code takes, on every
   * class a data part rides, the message's proof among them
   * [rsecFrm.h].  A shard of the ciphertext is one message, so it is
   * that long at most and the padded ciphertext, k x the shard, T of
   * them.  The longest message a proposal admits is the longest whose
   * stream fits that as if nothing in it compressed: the encoder's raw
   * form, the length's VLQ (7 bits a byte, each continued byte one less,
   * as huf.c writes it), a 0 and the message, so the caller is told one
   * length and the compression's win is the wire's alone.  A sign part
   * or a description no message holds -- the proofs and the bitmap grow
   * with n -- refuses the configuration.
   *
   * Two passes, the same at every seat.  The ticks count the trains' wire
   * time, a train's wire time its parity, and the parity (below) the tick of
   * the class that re-sends the train: so the first pass gives every train
   * the shards the steady loss expects to take of it (rsecFrmParity) and
   * derives the ticks from those, the table is derived from those ticks, or
   * where one is the longest its field holds from the step it could not
   * hold, and the second pass derives the longest message, the ingress
   * table's floor, the record and the ticks again from the table.  What the
   * first pass refuses stays refused */
  if (!(Shard = rsecFrmShard(DgramMax, TagSz, GATE_SIZE)))
    return (-1);
  pp = 0;
  kMax = 0;
  tickSat = legSat = 0;
  tickU = legU = sfU(0);
  tick0 = TickMs;
  leg0 = LegTickMs;
  row0 = BaseTickMs;
pass:
  if ((ShardMax = pp ? kMax * Shard : rsecFrmMax(DgramMax, TagSz, GATE_SIZE, S->lossPct)) <= HmacSz)
    return (-1);
  ShardMax -= HmacSz;
  UnitFixed = 3 * CommitSz + SigLen + MVAL_LEN + 2 * PfSz;
  /* a sign part is told by its length, so a payload's is no rotation's:
   * 3 x CommitSz + MVAL_LEN + 2 x PfSz is even, every width at least 2,
   * so never SignSz + 1, and from 58 it meets SignSz only at 64, which
   * no width gives (2 bytes 54 + 2 x PfSz, PfSz even; 4 bytes 60 + 2 x
   * PfSz, PfSz at least 4; past 4 bytes, past 64) while AC_HASH_MAX is
   * 64.  The longest sign part is a payload's, or a rotation's carrying
   * the end where the commit width is far below the sign width: 2 bytes
   * against 64 at three to five seats */
  TESTASSERT(UnitFixed != SignSz + SigLen && UnitFixed != SignSz + SigLen + 1);
  signMax = UnitFixed > SignSz + SigLen + 1 ? UnitFixed : SignSz + SigLen + 1;
  if (signMax > ShardMax || DESC_MAX > ShardMax)
    return (-1);
  PartMax = ShardMax;
  if (!pp)
    goto physics;
  /* The ingress table's floor, one position's exchange at this seat and
   * what each sender's egress holds besides: the trains of more than one
   * shard each other seat has in flight here under the position's name at
   * once, a re-send under its tag the same entry.  A sender's own value
   * broadcast's unit, beside its INITIAL to every seat, and at its fold a
   * leg (X, s) for every other member X, its unit beside its INITIAL to
   * every seat but X, N - 2 here: N - 1 units, each its sign part,
   * signMax the longest, and its data part, a shard of the
   * ciphertext, ShardMax the longest.  Or, toward this seat returning, a
   * recover leg of each member but this seat, its own among them, N - 1,
   * each the unit and the position's description, DESC_MAX the longest; a
   * description alone, from a record holding nothing to carry, in place of
   * those.  A sender runs these from its record, or from the position
   * still live once its agreement there is let go, its exchange's by then
   * sweeps, counted below, so the recovery's N - 1 units and descriptions
   * bound both, and a copy of a record is the retention's, made of parts
   * already counted here.  So N - 1 senders, each part with its
   * message's proof, a part a train that holds its entry while a fragment
   * of it is to come, a train of more than one fragment: of two shards or
   * more, or with parity, at the most a class it rides gives it.  And the sweeps: each
   * re-Puts what a seat is still owed, every live position's at once, so
   * more positions than one land here together, as many as a sender's
   * egress holds, which sends a fragment a message a turn, each after a
   * turn of every other message there: so every message a sender's egress
   * holds at once, EGR_TABLE of them, may be a train in flight to this
   * seat, beside the parts, whatever the loss, the datagram or the pace.
   * A row with parity, delivered at its first fragment, whose parity was
   * lost holds its entry until it is evicted, a delivered entry, the first
   * its sender gives up: that floor bounds the trains in flight, not what
   * is left of them.  And one entry more: every message takes an entry, a
   * train of one shard and no parity delivered at its first fragment,
   * never in flight and gone at once, but on a table full of trains in
   * flight it evicts one.  So the floor is no caller's
   * to size: a caller's table above it only holds more of what is left */
  {
    unsigned int u;
    unsigned int k;

    k = (signMax + HmacSz + Shard - 1) / Shard;
    u = k + pp[PAR_TICK + k - 1] > 1 || k + pp[PAR_LEG + k - 1] > 1 || k + pp[PAR_RCV + k - 1] > 1;
    k = (ShardMax + HmacSz + Shard - 1) / Shard;
    u += k + pp[PAR_TICK + k - 1] > 1 || k + pp[PAR_LEG + k - 1] > 1 || k + pp[PAR_RCV + k - 1] > 1;
    k = (DESC_MAX + HmacSz + Shard - 1) / Shard;
    u += k + pp[PAR_RCV + k - 1] > 1;
    TESTASSERT(u);                      /* the data part two shards or more, or with parity */
    u = (N - 1) * ((N - 1) * u + EGR_TABLE) + 1;
    if (!S->igrTable)
      S->igrTable = u;
    if (S->igrTable < u)
      return (-1);
  }
  {
    unsigned int n;
    unsigned int l;

    /* the fewest VLQ bytes n whose message, the room less n and the 0,
     * takes no more than n: the longest message */
    for (n = 1; ; ++n) {
      unsigned int b;
      unsigned int v;

      l = ShardMax * Threshold - 1 - n;
      for (v = l, b = 1; v >>= 7; ++b)
        --v;
      if (b <= n)
        break;
    }
    MsgMax = l;
  }
  /* the longest record a position can leave: a row entry for every
   * value broadcast, a payload at the wire's bound from every member
   * and this seat's own to every recipient; the retention holds at
   * least one, so a record always fits, and a retention of the default
   * refuses a membership past 28 seats at the default datagram, no
   * loss and rmd128's sign role: the operator's to size */
  RecMax = REC_HDR
         + (N - 1) * (RM_HDR + SigLen + MVAL_LEN + 2 * PfSz + ShardMax)
         + RM_HDR + SigLen + RM_LEAVES + (N - 1) * ShardMax;
  if (Retention < RecMax)
    return (-1);
physics:
  /* a datagram whose wire time pace's microsecond bits would wrap (none
   * where a long is 64 bits, past 508 bytes where it is 32), or whose
   * pace at the bandwidth is past the framer's four bytes */
  if (ShardDelayUs < 0
   && ((unsigned long)-1 / (IPUDP_HDR + DgramMax) < 8000000
    || ((IPUDP_HDR + DgramMax) * 8000000UL - 1) / BwLimit >= 0xffffffffUL))
    return (-1);
  /* the longest train, a message's k + m datagrams at its pace, past
   * the quarter of a long the framer paces a message within: none where
   * a long is 64 bits, a train past about 18 minutes where it is 32.  A
   * datagram's pace follows its message's own shard and the parity
   * grows with k, so the longest is the longest message's, every shard
   * of it full */
  {
    unsigned int k;
    unsigned int m;
    unsigned long d;

    k = (PartMax + HmacSz + Shard - 1) / Shard;
    pace(S, pp, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_DATA), PartMax, &m, &d);
    TESTASSERT(d);                      /* a pacing of 0 refused above; the bandwidth's a ceiling */
    if (k + m > (unsigned long)-1 / 4 / d)
      return (-1);
    train = (k + m) * d;
    pace(S, pp, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_BESIDE, AC_PART_DATA), PartMax, &m, &d);
    if (k + m > (unsigned long)-1 / 4 / d)
      return (-1);
    trainL = (k + m) * d;
  }
  {
    unsigned int m;
    unsigned int mVal;
    unsigned long d;
    unsigned long dVal;
    unsigned long unit;
    unsigned long unitL;
    unsigned long val;
    unsigned long valE;
    unsigned long valL;

    /* the datagrams of the sign part to the N - 1 other seats, and of a
     * value broadcast's row to them, each paced at its d, and of an
     * exchange leg's, at its class's parity */
    pace(S, pp, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_SIGN), signMax, &m, &d);
    unit = (unsigned long)(N - 1) * ((signMax + HmacSz + Shard - 1) / Shard + m);
    pace(S, pp, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_BESIDE, AC_PART_SIGN), signMax, &m, &d);
    unitL = (unsigned long)(N - 1) * ((signMax + HmacSz + Shard - 1) / Shard + m);
    pace(S, pp, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_INITIAL, 0), CommitSz, &mVal, &dVal);
    valL = 1 + mVal;
    pace(S, pp, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_ECHO, 0), CommitSz, &mVal, &dVal);
    valL += (unsigned long)N * (1 + mVal);
    pace(S, pp, AC_TAG_BYTE(AC_CLS_LEG, AC_KIND_READY, 0), CommitSz, &mVal, &dVal);
    valL = (unsigned long)(N - 1) * (valL + (unsigned long)N * (1 + mVal));
    pace(S, pp, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_ECHO, 0), CommitSz, &mVal, &dVal);
    valE = (unsigned long)(N - 1) * (1 + mVal);
    pace(S, pp, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_INITIAL, 0), CommitSz, &mVal, &dVal);
    val = (unsigned long)(N - 1) * (1 + mVal);
    if (!TickMs) {
      unsigned long tick;

      /* What an (initial, v) with a unit beside it takes to be answered
       * for at the declared physics, so the sweeps of an agreement this
       * seat holds its own back for before it says it again
       * (INIT_SWEEPS), and what step 2's patience waits in.  The tick is
       * one step's send, the host's answer there and back, and the
       * path's delay at each one-way crossing of the value's broadcast,
       * from this seat's launch to its last ACCEPTED (K_VAL), with no
       * fault.  The step is one broadcast's INITIAL with its unit beside it, the sign part (a
       * payload's signed header, signature, masked share and proofs; a
       * rotation's and a noop's are shorter) and the data part, which
       * may be as long as the framer's longest message (the train
       * above), each datagram its shards and its parity, to the N - 1
       * other seats at the declared bandwidth, and the ECHO of its v from
       * each.  A seat ECHOes only once it holds the whole unit, and both
       * parts leave on this seat's one egress, so the longest train is
       * summed with the sign part's, never in place of it.  Where no
       * path is crossed that is the step's send and the hosts' answers,
       * twice hostMs, the figure a host measures of itself.  The tick
       * is a clock, never a budget: a pass carries what the sweep owes,
       * every instance of every live position; the talk Puts only while the framer has less than the
       * tick's own send ahead of it, so a backlog there holds the pass's
       * re-sends, though not its steps that say nothing (ownStop),
       * and a pass that runs past its tick has the next tick start when
       * it ends (passLong counts them).  The exchange legs a SUBSET
       * starts at once are their own step, swept at their own cadence
       * (below); a recover leg's step, one unit and a description to one
       * seat, lies inside this one, so recover legs ride the tick.
       * Patience and the abandon, counted in sweeps, stretch with a
       * pass.  A tick past what TickMs holds is the longest it holds.
       * The datagrams, the sign part's, the longest train's and the
       * value's INITIAL and ECHO rows, each kind at its own parity,
       * summed in milliseconds by d's quotient and remainder, so no
       * product passes what a long holds where it is 32 bits */
      tick = (unit * (d % 1000) + (N - 1) * (train % 1000) + val * (dVal % 1000)) / 1000
           + valE * (dVal % 1000) / 1000;
      TickMs = (unsigned int)-1;
      if (d / 1000 && unit > (TickMs - tick) / (d / 1000))
        goto longest;
      tick += unit * (d / 1000);
      if (train / 1000 && N - 1 > (TickMs - tick) / (train / 1000))
        goto longest;
      tick += (N - 1) * (train / 1000);
      if (dVal / 1000 && val + valE > (TickMs - tick) / (dVal / 1000))
        goto longest;
      tick += (val + valE) * (dVal / 1000);
      if (S->hostMs > (TickMs - tick) / 2)
        goto longest;
      tick += 2UL * S->hostMs;
      if (S->delayMs > (TickMs - tick) / K_VAL)
        goto longest;
      TickMs = tick + K_VAL * S->delayMs;
longest:
      /* where the tick is the longest it holds, the parity table's wait
       * for a sweep is the step it could not hold, microseconds in the
       * soft float, which nothing saturates: the seat's sweep comes at
       * the longest tick, but what it re-sends is answered no sooner
       * than the step's send ends */
      if (!pp && TickMs == (unsigned int)-1) {
        tickSat = 1;
        tickU = sfAdd(sfAdd(sfMul(sfU(unit), sfU(d)), sfMul(sfU(N - 1), sfU(train))),
                      sfMul(sfAdd(sfU(val), sfU(valE)), sfU(dVal)));
        tickU = sfAdd(tickU, sfAdd(sfMul(sfU(2000), sfU(S->hostMs)),
                                   sfMul(sfU(1000UL * K_VAL), sfU(S->delayMs))));
      }
      if (TickMs < 50)
        TickMs = 50;
    }
    /* The exchange legs' cadence: one exchange at the declared physics,
     * derived whether the tick is or not.  The SUBSET
     * starts every exchange leg of its members at once, each a
     * broadcast among all N seats, so this seat says, at the most, in
     * each of the N - 1 legs it initiates, the INITIAL to the N - 1
     * other seats and its unit beside it, the sign part and the data
     * part, to the N - 2 of them that are not the member, which holds
     * its own: N - 2 of the step above's unit and of its N - 1 trains;
     * and in each of the N (N - 1) legs it takes part in, its ECHO and
     * its READY to the N - 1 other seats, its own to itself a hand-back
     * and never the wire's.  (N - 1)^2 INITIALs and N (N - 1)^2 ECHOs
     * and as many READYs, each kind at its own parity, are N - 1 sends
     * of the INITIAL, N ECHOs and N READYs to the N - 1; then the host's
     * answer there and back, and the path's delay at each one-way
     * crossing from a leg's making here to its last ACCEPTED, its
     * initiator's SUBSET among them (K_LEG).  They share
     * this seat's one egress, whose turns finish them together, so a
     * leg's HOLDING comes back only once the whole exchange has left: a
     * tick shorter re-sends what cannot yet have been answered.  Each
     * term, c things of w microseconds, summed in milliseconds by w's quotient
     * and c's thousands, the microseconds under a millisecond summed
     * across the terms before the one division, so the sum is the
     * floor of the microseconds' own and no product passes what a long
     * holds where it is 32 bits.  Past what LegTickMs holds the longest
     * it holds, as the tick's, which the half-clock check below refuses
     * where a long is 32 bits; a tick at the least, as a set one must
     * be (below) */
    if (!LegTickMs) {
      unsigned long c;
      unsigned long k;
      unsigned long w;
      unsigned long r;
      unsigned long leg;
      unsigned int i;

      LegTickMs = (unsigned int)-1;
      for (leg = r = 0, i = 0; i < 3; ++i) {
        if (!i) {
          c = unitL;
          k = N - 2;
          w = d;
        } else if (i == 1) {
          c = N - 1;
          k = N - 2;
          w = trainL;
        } else {
          c = valL;
          k = N - 1;
          w = dVal;
        }
        if (c > (unsigned long)-1 / k)
          goto legLongest;
        c *= k;
        if (w / 1000 && c > (LegTickMs - leg) / (w / 1000))
          goto legLongest;
        leg += c * (w / 1000);
        if (w % 1000 && c / 1000 > (LegTickMs - leg) / (w % 1000))
          goto legLongest;
        leg += c / 1000 * (w % 1000);
        r += c % 1000 * (w % 1000);
      }
      if (r / 1000 > LegTickMs - leg)
        goto legLongest;
      leg += r / 1000;
      if (S->hostMs > (LegTickMs - leg) / 2)
        goto legLongest;
      leg += 2UL * S->hostMs;
      if (S->delayMs > (LegTickMs - leg) / K_LEG)
        goto legLongest;
      LegTickMs = leg + K_LEG * S->delayMs;
legLongest:
      /* and the exchange's, as the tick's */
      if (!pp && LegTickMs == (unsigned int)-1) {
        legSat = 1;
        legU = sfAdd(sfAdd(sfMul(sfMul(sfU(unitL), sfU(N - 2)), sfU(d)),
                           sfMul(sfMul(sfU(N - 1), sfU(N - 2)), sfU(trainL))),
                     sfMul(sfMul(sfU(valL), sfU(N - 1)), sfU(dVal)));
        legU = sfAdd(legU, sfAdd(sfMul(sfU(2000), sfU(S->hostMs)), sfMul(sfU(1000UL * K_LEG), sfU(S->delayMs))));
      }
      if (LegTickMs < TickMs)
        LegTickMs = TickMs;
    }
    /* The base tick, the agreements' sweeps: the feedback of a send
     * with nothing beside it, as the tick is that of an INITIAL with
     * its unit.  A round is a
     * broadcast by every seat in each of the N agreements, all of them
     * at once, so this seat says in it, to the N - 1 others, N INITIALs
     * and N x N ECHOs and as many READYs.  A row waits a turn of the
     * framer's slots, a datagram of each message ahead of it, at most
     * the N - 2 units an exchange sends and the value broadcast's one to
     * each of the N - 1, a unit two messages; and a broadcast is four
     * sends, each one's row answering the one before, from its INITIAL
     * to its last ACCEPTED (X_QUIET), so four turns.  Then the host's
     * answer there and back and the path's crossings, a leg's, a seat's
     * round turning within a crossing of another's.  What nothing rides
     * beside is heard of no later than what a unit does, so the tick at
     * most, where it is also left when a sum would pass it */
    if (!BaseTickMs) {
      unsigned long c;
      unsigned long k;
      unsigned long w;
      unsigned long r;
      unsigned long row;
      unsigned int i;

      BaseTickMs = TickMs;
      pace(S, pp, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_ECHO, 0), 0, &mVal, &dVal);
      valE = (unsigned long)N * (1 + mVal);
      pace(S, pp, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_READY, 0), 0, &mVal, &dVal);
      valE += (unsigned long)N * (1 + mVal);
      pace(S, pp, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_INITIAL, 0), 0, &mVal, &dVal);
      valE += 1 + mVal;
      for (row = r = 0, i = 0; i < 2; ++i) {
        if (!i) {
          c = valE * (N - 1);
          k = N;
          w = dVal;
        } else {
          c = 2UL * (N - 1) * (N - 1);
          k = X_QUIET;
          pace(S, pp, AC_TAG_BYTE(AC_CLS_DIST, AC_KIND_BESIDE, AC_PART_DATA), PartMax, &mVal, &w);
        }
        if (c > (unsigned long)-1 / k)
          goto rowLongest;
        c *= k;
        if (w / 1000 && c > (TickMs - row) / (w / 1000))
          goto rowLongest;
        row += c * (w / 1000);
        if (w % 1000 && c / 1000 > (TickMs - row) / (w % 1000))
          goto rowLongest;
        row += c / 1000 * (w % 1000);
        r += c % 1000 * (w % 1000);
      }
      if (r / 1000 > TickMs - row)
        goto rowLongest;
      row += r / 1000;
      c = S->rowHostMs ? S->rowHostMs : S->hostMs;
      if (c > (TickMs - row) / 2)
        goto rowLongest;
      row += 2 * c;
      if (S->delayMs > (TickMs - row) / K_LEG)
        goto rowLongest;
      row += K_LEG * S->delayMs;
      /* never under the tick's own floor, nor past the tick */
      BaseTickMs = row >= 50 ? row : TickMs < 50 ? TickMs : 50;
rowLongest:
      ;
    }
  }
  /*
   * The parity table, from the first pass's ticks (or their steps,
   * below, where one is the longest it holds).  Parity is bandwidth
   * spent for latency: a train the framer cannot decode is re-sent whole
   * by BPR at its class's next sweep, while its redundant shards cost
   * only the wire, the framer dropping them at the ingress.  So m is
   * chosen per class of train, the same at every seat: the m, k + m
   * within 256, least of the expected time to deliver,
   *
   *   E = r (k + m) s (1 + F) + W + P x R,
   *
   * f the chance a train fails under independent loss at lossPct,
   * P(Bin(k + m, p) > m), s one datagram's wire time at the bandwidth,
   * its headers counted (a full one a part's, a row's its own).  A
   * sender owes each of its r recipients the train, all on its one
   * egress, and where BPR's re-send retires on each recipient's own
   * word each whose train fails, F, is sent it whole again; R is the
   * sweep of the train's class (the agreements' base tick, the exchange
   * legs' leg tick, the others' the tick; where one is the longest its field holds, the step it
   * could not hold, in the soft float; the legs' at least the tick's)
   * and P the chance the count the train is read toward goes short at
   * that sweep.  Never of the Byzantine budget: with patience a
   * seat waits for all n before it goes on at n - t, so a count's spare
   * is what is left once t of the others are written off, of c = n - 1
   * - t sources, P(Bin(c, f) > c - need).  The least m of equal times.
   *
   * A part, or any train of k >= 2, by its class's column: it gates its
   * recipient's ECHO with its INITIAL (the beside flag), E - 1 of the
   * others, and a member's message is assembled from T of the units it
   * is sent, each its sign part, which carries its share, and its data
   * part, its shard, so need is the larger, at n = 3, t = 0 T = 2 = n - 1
   * and every part needed; a recover leg's own gate, 1 of 1, delays
   * only that leg's re-send, which F prices, and its returner waits on T
   * of the n - 1 - t legs, so its need is T.  The recipients a value
   * broadcast's n - 1, a leg's n - 2 (not its member), a recover leg's
   * its one returner.  A part leaves beside an INITIAL, whose loss also
   * has the initiator send the recipient the unit again (no HOLDING), so
   * F is the part's f or its INITIAL's, and P the part's own, the
   * INITIAL's wait its row's.
   *
   * A row of one shard, by class and kind, r the n - 1 others: an ECHO
   * is read toward more than (n + t) / 2 echoes, E, need E - 1 of the
   * others, and a READY toward 2t + 1, need 2t; an INITIAL gates the
   * recipient's ECHO, as an ECHO's need, and that of a broadcast with a
   * part beside it (classes 1 to 3) with the part, so its loss has the
   * initiator send the unit again: W, its f the unit's wire time to the
   * part's recipients, sign part, data part and, on a recover leg, the
   * description, each its first pass's train.  A re-send retires on its
   * recipient's own word and on nothing else, and three words ride the
   * ECHOes and READYs that no other seat can carry for their sender, so
   * a word has no spare at any t: a READY's that its sender has accepted
   * (and holds its recipient's accept), one of one beside its count,
   * which at t = 0 needs nothing; an ECHO's to its initiator that it
   * holds the INITIAL and what rode beside it (HOLDING), whose loss has
   * the initiator send it the unit again, W at that one recipient, until
   * the recipient sees the INITIAL sent again and its answer comes: its
   * framer delivers a re-send only at a fragment at an index its first
   * train held (rsecFrm.h), so the term is f W / (seen (1 - f)), seen
   * from the INITIAL's own m, in a second pass of the rows once that m
   * is had.  An ECHO is said again to every seat until this seat's
   * accept, whatever arrived, so its F is 0; an INITIAL and a READY are
   * said again to the recipient whose word has not come.  A recover leg
   * is n = 2, t = 0.  The rows first, since a part reads its INITIAL's f
   * and the HOLDING ECHO its seen.
   *
   * A train of k data shards fits where its least E is short of the 256
   * the code takes and no less than a shard fewer's.  rsec takes k + m
   * <= 256, and no tighter bound; short of it is the test on the least
   * E's m, which the cap would otherwise have chosen: at the cap more
   * parity might have done better, and where a train is long enough, or
   * its class's sweep soon enough, that no parity under the cap pays for
   * itself, E counting one retry, the least falls, the train given up to
   * the sweep.  The longest message (above) is the most k every fewer of
   * which fits on every column.  With no loss f is 0 everywhere and so
   * is m, and every k fits.  The table is s, R, p, n, t, T and the first
   * pass's lengths alone, so every seat derives it alike.  The
   * binomial's terms run in one row of the triangle from k + m = 1 to
   * 256, its tails summed as positive terms from the ends, never 1 less
   * a sum; a column stops at the m where its wire time alone passes its
   * least E, since E only grows past it.
   */
  if (!pp) {
    struct sf dp[257];
    struct sf lo[257];
    struct sf best[3][257];
    struct sf cf[AC_SEATS];
    struct sf rowBest[PAR_SZ - PAR_ROW];
    struct sf r[3];
    struct sf rB;
    struct sf fI[3];
    struct sf wU[3];
    struct sf w1;
    struct sf sn[3];
    struct sf one;
    struct sf pr;
    struct sf qr;
    struct sf s;
    struct sf sr;
    struct sf up;
    struct sf lb;
    struct sf x;
    struct sf e;
    unsigned long sd;
    unsigned int left;
    unsigned int nn;
    unsigned int mm;
    unsigned int k;
    unsigned int i;
    unsigned int w;
    unsigned int c;
    unsigned int need;
    unsigned int ph;
    unsigned int nr;
    int xs;
    unsigned char st[3][257];         /* 0 none, 1 a least E, 2 the least */
    unsigned char rowSt[PAR_SZ - PAR_ROW];

    memset(par, 0, PAR_SZ);
    kMax = 256;
    if (S->lossPct) {
      one = sfU(1);
      pr = sfDiv(sfU(S->lossPct), 100);
      qr = sfDiv(sfU(100 - S->lossPct), 100);
      /* a full datagram's wire time, a part's shard; a row's its own,
       * its value and its proof */
      if (ShardDelayUs >= 0)
        sd = ShardDelayUs;
      else {
        sd = (IPUDP_HDR + DgramMax) * 8000000UL;
        sd = sd / BwLimit + (sd % BwLimit != 0);
      }
      s = sfU(sd);
      if (ShardDelayUs < 0) {
        sd = (IPUDP_HDR + DgramMax - Shard + CommitSz + HmacSz) * 8000000UL;
        sd = sd / BwLimit + (sd % BwLimit != 0);
      }
      sr = sfU(sd);
      /* each sweep's wait, the tick's and the leg tick's, or where one is
       * the longest it holds the step it could not (above), the legs'
       * at least the tick's */
      r[0] = r[2] = tickSat ? tickU : sfMul(sfU(TickMs), sfU(1000));
      r[1] = legSat ? legU : sfMul(sfU(LegTickMs), sfU(1000));
      if (sfLess(r[1], r[0]))
        r[1] = r[0];
      /* an agreement's rows', the base tick */
      rB = tickSat && BaseTickMs == TickMs ? tickU : sfMul(sfU(BaseTickMs), sfU(1000));
      /* the unit an INITIAL's loss has sent again, in its first pass's
       * trains, to each recipient of its part: the sign part and the
       * longest data part, a value broadcast's to the n - 1 others, a
       * leg's to the n - 2 but the member, a recover leg's with the
       * description to its one returner */
      k = (signMax + HmacSz + Shard - 1) / Shard;
      i = k + rsecFrmParity(k, S->lossPct);
      k = (PartMax + HmacSz + Shard - 1) / Shard;
      i += k + rsecFrmParity(k, S->lossPct);
      wU[0] = sfMul(sfU((N - 1) * i), s);
      wU[1] = sfMul(sfU((N - 2) * i), s);
      w1 = sfMul(sfU(i), s);
      k = (DESC_MAX + HmacSz + Shard - 1) / Shard;
      i += k + rsecFrmParity(k, S->lossPct);
      wU[2] = sfMul(sfU(i), s);
      /* C(n - 1 - t, i), every i */
      c = N - 1 - MaxByz;
      cf[0] = one;
      for (i = 1; i <= c; ++i)
        cf[i] = sfDiv(sfMul(cf[i - 1], sfU(c - i + 1)), i);
      memset(st, 0, sizeof (st));
      memset(rowSt, 0, sizeof (rowSt));
      for (ph = 0; ph < 3; ++ph) {
        dp[0] = one;
        for (i = 1; i < sizeof (dp) / sizeof (dp[0]); ++i)
          dp[i] = sfU(0);
        /* the second pass of the rows: the ECHOes to an initiator that
         * carry HOLDING alone, their W at the chance the INITIAL sent
         * again is seen (below) */
        if (ph == 1)
          for (w = 0; w < sizeof (rowSt); ++w)
            rowSt[w] = w / 3 && w % 3 == AC_KIND_ECHO ? 0 : 2;
        left = ph == 2 ? 3 * (sizeof (st[0]) - 1) : ph ? 3 : sizeof (rowSt);
        for (nn = 1; nn < sizeof (dp) / sizeof (dp[0]) && left; ++nn) {
          /* the row nn of the triangle, P(Bin(nn, p) = j), and its
           * lower tails, P(Bin(nn, p) <= j) */
          for (i = nn; i; --i)
            dp[i] = sfAdd(sfMul(dp[i], qr), sfMul(dp[i - 1], pr));
          dp[0] = sfMul(dp[0], qr);
          lo[0] = dp[0];
          for (i = 1; i < nn; ++i)
            lo[i] = sfAdd(lo[i - 1], dp[i]);
          /* every k + m = nn, m from nn - 1 down, up its upper tail f */
          up = sfU(0);
          for (mm = nn; mm--;) {
            up = sfAdd(up, dp[mm + 1]);
            k = nn - mm;
            if (ph < 2) {
              if (k > 1)
                continue;
              /* the rows, class by kind; a recover leg's n = 2, t = 0 */
              for (w = 0; w < sizeof (rowSt); ++w) {
                if (rowSt[w] > 1)
                  continue;
                nr = w / 3 == AC_CLS_RCV ? 2 : N;
                lb = sfMul(sfU((nr - 1) * nn), sr);
                if (rowSt[w] && !sfLess(lb, rowBest[w])) {
                  rowSt[w] = 2;
                  --left;
                  continue;
                }
                /* c of n - 1 - t, need E - 1 = (n + t) / 2, the ECHOes
                 * an INITIAL gates as an ECHO counts them, or 2t; C(1,
                 * 0) is cf's too.  A READY carries this seat's word that
                 * it has accepted, which retires its recipient's re-sends
                 * to this seat and which no other seat can carry for it:
                 * a leg of its own, one of one, beside the count */
                i = w / 3 == AC_CLS_RCV ? 0 : MaxByz;
                c = nr - 1 - i;
                need = w % 3 == AC_KIND_READY ? 2 * i : (nr + i) / 2;
                x = sfTail(cf, c, need, up, lo[mm]);
                if (w % 3 == AC_KIND_READY)
                  x = sfAdd(x, up);
                /* an ECHO is said again to every seat until this
                 * seat's accept, whatever arrived, so its loss costs no
                 * re-send of its own; an INITIAL and a READY are said
                 * again to the recipient whose word has not come */
                e = sfAdd(w % 3 == AC_KIND_ECHO ? lb : sfMul(lb, sfAdd(one, up)),
                          sfMul(x, w / 3 == AC_CLS_ACS ? rB : r[w / 3 == AC_CLS_LEG]));
                /* the unit an INITIAL's loss has sent again, to each of
                 * its recipients, and an ECHO's to its initiator, which
                 * carries this seat's word that it holds the INITIAL and
                 * what rode beside it (HOLDING), lost the initiator's
                 * reason to send it all again */
                if (w / 3 && w % 3 == AC_KIND_INITIAL)
                  e = sfAdd(e, sfMul(up, wU[w / 3 - 1]));
                if (w / 3 && w % 3 == AC_KIND_ECHO)
                  e = sfAdd(e, ph ? sfQuo(sfMul(up, w / 3 == AC_CLS_RCV ? wU[2] : w1), sfMul(sn[w / 3 - 1], lo[mm]))
                                  : sfMul(up, w / 3 == AC_CLS_RCV ? wU[2] : w1));
                if (!rowSt[w] || sfLess(e, rowBest[w])) {
                  rowBest[w] = e;
                  par[PAR_ROW + w] = mm;
                  rowSt[w] = 1;
                }
              }
              continue;
            }
            /* the columns: the value broadcasts' unit to the n - 1
             * others, a leg's to the n - 2 but its member, a recover
             * leg's to its returner */
            for (xs = 0, w = 0; w < 3; ++w) {
              if (st[w][k] > 1)
                continue;
              lb = sfMul(sfU((w == 2 ? 1 : w ? N - 2 : N - 1) * nn), s);
              if (st[w][k] && !sfLess(lb, best[w][k])) {
                st[w][k] = 2;
                --left;
                continue;
              }
              /* a part gates its recipient's ECHO with its INITIAL, E - 1
               * of the others, and its member's message needs T units: at
               * n = 3, t = 0, E - 1 is 1 and T 2, every part needed; a
               * recover leg's own gate delays only its re-send, which F
               * prices, and its returner waits on T of the legs */
              if (xs != 1 + (w == 2)) {
                x = sfTail(cf, N - 1 - MaxByz, w != 2 && (N + MaxByz) / 2 > Threshold ? (N + MaxByz) / 2 : Threshold,
                           up, lo[mm]);
                xs = 1 + (w == 2);
              }
              e = sfAdd(sfMul(lb, sfAdd(one, sfAdd(up, sfMul(fI[w], lo[mm])))), sfMul(x, r[w]));
              if (!st[w][k] || sfLess(e, best[w][k])) {
                best[w][k] = e;
                par[256 * w + k - 1] = mm;
                st[w][k] = 1;
              }
            }
          }
        }
        /* a part's INITIAL's f, its class's; and the chance that
         * INITIAL sent again is seen by a receiver that holds it: its
         * framer delivers a train again only at a fragment at an index
         * it holds (rsecFrm.h), so of the c = 1 + m its first send
         * carried, J held, the next send is seen unless those J are all
         * lost, 1 - p^J, J >= 1 since it was delivered: the sum over
         * j < c lost of P(j) (1 - p^(c - j)) over 1 - p^c, each 1 - p^x
         * the positive q (1 + p + ... + p^(x - 1)) */
        for (w = 0; !ph && w < 3; ++w) {
          struct sf pw[257];
          struct sf lt[257];
          struct sf sum;
          struct sf nrm;
          unsigned int j;

          for (fI[w] = pr, i = par[PAR_ROW + 3 * (w + 1) + AC_KIND_INITIAL]; i; --i)
            fI[w] = sfMul(fI[w], pr);
          c = 1 + par[PAR_ROW + 3 * (w + 1) + AC_KIND_INITIAL];
          lt[0] = one;
          for (i = 1; i <= c; ++i)
            lt[i] = sfU(0);
          for (j = 1; j <= c; ++j) {
            for (i = j; i; --i)
              lt[i] = sfAdd(sfMul(lt[i], qr), sfMul(lt[i - 1], pr));
            lt[0] = sfMul(lt[0], qr);
          }
          /* pw[x] = 1 - p^x, positive terms */
          pw[0] = sfU(0);
          for (sum = qr, i = 1; i <= c; ++i) {
            pw[i] = i == 1 ? qr : sfAdd(pw[i - 1], sum);
            sum = sfMul(sum, pr);
          }
          for (nrm = pw[c], sum = sfU(0), i = 0; i < c; ++i)
            sum = sfAdd(sum, sfMul(lt[i], pw[c - i]));
          sn[w] = sfQuo(sum, nrm);
        }
      }
      for (kMax = 0; kMax < 256; ++kMax) {
        for (w = 0; w < 3 && par[256 * w + kMax] < 255 - kMax
                    && (!kMax || par[256 * w + kMax] >= par[256 * w + kMax - 1]); ++w)
          ;
        if (w < 3)
          break;
      }
    }
    pp = par;
    TickMs = tick0;
    LegTickMs = leg0;
    BaseTickMs = row0;
    goto pass;
  }
  if (trainL > train)
    train = trainL;
  /* a tick whose microseconds, with the longest train the talk's last
   * Put leaves ahead of it, pass half the seat's clock, which its
   * differences would read as already due: none where a long is 64
   * bits, past about 35 minutes where it is 32 */
  if (((unsigned long)-1 / 2 - train) / 1000 < TickMs
   || ((unsigned long)-1 / 2 - train) / 1000 < LegTickMs)
    return (-1);
  if (LegTickMs < TickMs || BaseTickMs > TickMs)
    return (-1);
  /* the patience, in sweeps, a seat waits for all n before it goes on
   * at n - t, so as not to spend the Byzantine budget against an honest
   * laggard: an honest seat's row of a round arrives here within one
   * feedback cycle of this seat's own while that seat's pass fits its
   * base tick -- its round turned at most a delay and a host's answer after
   * this seat's, its send is paced within its pass, and the row crosses
   * in a delay -- which the base tick above holds, a round's own
   * broadcast; and the sweep that first counts the round
   * may come at once, the round having started inside a pass.  One
   * partial sweep and one base tick.  A seat whose pass runs past its
   * base tick is late by what the pass carries, and this seat's own passes,
   * stretched by its own load, are the only measure it has of that.  A
   * row lost past its parity is BPR's: re-sent in the sender's next
   * pass.  A sweep that re-sends is a sweep that made no progress, so to
   * those two the sweeps the declared loss retries: the steady loss's,
   * a wait reading about three rows of every other seat's broadcast,
   * 3(n - 1) of a datagram each, a row lost only with all m + 1 of its
   * datagrams (pace's parity), so at loss^(m + 1) a send, and re-sent a
   * sweep later, so the sweeps until every row has arrived 99 times in
   * 100, by the union bound, rows x (loss^(m + 1))^(r + 1) <= 1/100, in
   * hundredths; and the burst's, every sweep in it a retry */
  if (!Patience) {
    unsigned long x;
    unsigned long d;
    unsigned int m;
    unsigned int j;

    Patience = 2;
    if (S->lossPct) {
      /* the least parity of the agreement's rows a wait reads, the row
       * lost likeliest: at t = 0 no READY but a seat's own is read */
      pace(S, par, AC_TAG_BYTE(AC_CLS_ACS, AC_KIND_ECHO, 0), 1, &m, &d);
      for (j = AC_KIND_INITIAL; j <= (MaxByz ? AC_KIND_READY : AC_KIND_ECHO); ++j)
        if (par[PAR_ROW + 3 * AC_CLS_ACS + j] < m)
          m = par[PAR_ROW + 3 * AC_CLS_ACS + j];
      for (x = 3UL * (N - 1) * 100 * 100; ; ++Patience) {
        for (j = 0; j <= m && x > 100; ++j)
          x = (x * S->lossPct + 99) / 100;
        if (x <= 100)
          break;
      }
    }
    /* both waits are the agreement's sweeps, a base tick apart.  A round
     * waits for rows alone, its patience these sweeps and one more: a row
     * goes again no sooner than the second sweep after its first saying,
     * so the first sweep of a round's wait is no chance to send it again.
     * Step 2 waits for the other seats' values and the units beside them,
     * each said again within INIT_SWEEPS of its saying, sent at the
     * declared physics: its patience is in those,
     * ticks here and given the library in sweeps.  The burst is as long to
     * either */
    RowPatience = Patience + 1;
    /* a patience past what an unsigned int holds, no abandon passes */
    if (S->burstMs) {
      j = (S->burstMs - 1) / TickMs + 1;
      if (j > (unsigned int)-1 - Patience)
        return (-1);
      Patience += j;
      m = (S->burstMs - 1) / BaseTickMs + 1;
      if (m > (unsigned int)-1 - RowPatience)
        return (-1);
      RowPatience += m;
    }
  } else
    RowPatience = Patience + 1;
  /* the abandon, the deployment's: the sweeps an instance runs before
   * it stops, how long the deployment holds its memory, past the
   * patience [bkr94acs.h] -- and where t allows a member gone, at least
   * one agreement with it gone, every patience running out in full: the
   * launch's tick, the first phase of the agreements that decide 1,
   * three rounds each waiting its patience, step 2's patience, and the
   * first phase of those that decide 0, whose SUBSET the pass that
   * reaches the abandon still returns.  An abandon inside that stops
   * every position at its agreement whenever one seat is silent.  The
   * agreement's sweeps fall a base tick apart, from wherever its wait
   * began between two of them: a round's patience of them, and a base
   * tick for its own rows after the turn; step 2's, INIT_SWEEPS for each
   * of its own, and one more where its wait began.  That is the longest,
   * counted on the base tick, past the launch's tick, and the position
   * launched anywhere in a tick of its count: one tick more, rounded up.
   * No product wraps, or the derive refuses */
  if (Patience > (unsigned int)-1 / INIT_SWEEPS)
    return (-1);
  if (Abandon <= Patience)
    return (-1);
  if (S->t) {
    unsigned long w;

    w = (unsigned long)Patience * INIT_SWEEPS;
    if (w == (unsigned long)-1 || RowPatience >= ((unsigned long)-1 - w - 1) / 6)
      return (-1);
    w += 1 + 6UL * RowPatience + 6;
    if (w > (unsigned long)-1 / BaseTickMs)
      return (-1);
    w = (w * BaseTickMs - 1) / TickMs + 1;
    if (Abandon < 2 || Abandon - 2 < w)
      return (-1);
  }
  return (0);
}

/* what acDerive and acInit derive from: nothing the caller left in the
 * derived fields */
#define DERIVE_FROM(S) ((S)->shardDelayUs = -1, (S)->tickMs = (S)->legTickMs = (S)->baseTickMs = (S)->patience \
  = (S)->rounds = 0)

int
acDerive(
  struct acPar *S
){
  unsigned char par[PAR_SZ];

  if (!S)
    return (-1);
  DERIVE_FROM(S);
  return (derive(S, par));
}

int
acParity(
  const struct ac *V
 ,unsigned int cls
 ,unsigned int kind
 ,unsigned int k
){
  if (!V || cls > 3 || kind > 3 || k < 1 || k > 256)
    return (-1);
  return (PARITY(V->par, AC_TAG_BYTE(cls, kind, 0), k));
}

#ifdef AC_TEST
/* and acTestDerive, acTestInit and acTestPace: the knobs standing where
 * they are set */
#define DERIVE_KNOBS(S, t) ((S)->shardDelayUs = (t)->shardDelayUs, (S)->tickMs = (t)->tickMs, \
  (S)->legTickMs = (t)->legTickMs, (S)->baseTickMs = (t)->baseTickMs, (S)->patience = (t)->patience, (S)->rounds = (t)->rounds)

int
acTestDerive(
  struct acPar *S
 ,const struct acTest *t
){
  unsigned char par[PAR_SZ];

  if (!S || !t)
    return (-1);
  DERIVE_KNOBS(S, t);
  return (derive(S, par));
}

int
acTestPace(
  const struct acPar *S
 ,const struct acTest *t
 ,unsigned char byte
 ,unsigned int payLen
 ,unsigned int *m
 ,unsigned long *d
){
  struct acPar q;
  unsigned char par[PAR_SZ];

  if (!S || !t)
    return (-1);
  q = *S;
  DERIVE_KNOBS(&q, t);
  if (derive(&q, par) || payLen + q.hmacSz > 256 * q.shard)
    return (-1);
  pace(&q, par, byte, payLen, m, d);
  return (0);
}
#endif

/*
 * realloc as the framers take it, their size an unsigned long, which is
 * another type than size_t where a long is 32 bits
 */
static void *
frmRealloc(
  void *p
 ,unsigned long n
){
  return (realloc(p, n));
}

/*
 * A seat, its parameters derived: the plugs from the sign and commit
 * suites, the signing identity minted, its public key the caller's to
 * publish (acPub), the tables and the retention allocated.  The seat, or 0 with
 * it freed where an allocation failed.
 */
static struct ac *
make(
  struct ac *V
){
  const struct acPar *S;
  unsigned char *wa;
  const unsigned char *pubp;

  S = &V->p;
  MlsPlug.a = Sign->alloc;
  MlsPlug.i = Sign->init;
  MlsPlug.u = Sign->update;
  MlsPlug.f = Sign->final;
  MlsPlug.d = free;
  MlsPlug.h = SignH;
  SssPlug.a = RsecPlug.a = Commit->alloc;
  SssPlug.i = RsecPlug.i = Commit->init;
  SssPlug.u = RsecPlug.u = Commit->update;
  SssPlug.f = RsecPlug.f = Commit->final;
  SssPlug.d = RsecPlug.d = free;
  SssPlug.h = RsecPlug.h = CommitH;
  V->qCap = 64 * N;
#ifdef AC_TEST
  if (V->test && V->test->qCap)
    V->qCap = V->test->qCap;
#endif
  if (!(V->ubuf = TESTALLOC(V, AC_MEM_MAKE, 0, malloc(PartMax)))
   || !(V->pbuf = TESTALLOC(V, AC_MEM_MAKE, 1, malloc(ShardMax * Threshold)))
   || !(V->hCtx = TESTALLOC(V, AC_MEM_MAKE, 2, malloc(Commit->tsize() > Sign->tsize()
                                                     ? Commit->tsize() : Sign->tsize())))
   || !(V->q = TESTALLOC(V, AC_MEM_MAKE, 3, malloc(V->qCap * sizeof (*V->q))))
   || !(V->rec = TESTALLOC(V, AC_MEM_MAKE, 4, malloc(Retention)))
   || !(V->tab = TESTALLOC(V, AC_MEM_MAKE, 5, calloc(1, CTX_TAB_SZ)))
   || !(V->kmac = TESTALLOC(V, AC_MEM_MAKE, 6, calloc(N, V->kmacSz = Kdf->ktsize())))
   || !(V->sc = TESTALLOC(V, AC_MEM_MAKE, 7, calloc(N, sizeof (*V->sc))))
   || !(V->rttUs = TESTALLOC(V, AC_MEM_MAKE, 8, calloc(N, sizeof (*V->rttUs))))
   || !(V->tickNow = TESTALLOC(V, AC_MEM_MAKE, 9, calloc(2 * N, sizeof (*V->tickNow))))
   || !(V->rttNum = TESTALLOC(V, AC_MEM_MAKE, 10, calloc(N, sizeof (*V->rttNum))))
   || !(V->rttOpen = TESTALLOC(V, AC_MEM_MAKE, 11, calloc(2 * N, 1)))
   || !(V->rtab = TESTALLOC(V, AC_MEM_MAKE, 12, malloc(RT_SZ(V))))
   || !(V->rowTick = TESTALLOC(V, AC_MEM_MAKE, 13, calloc(4 * N, sizeof (*V->rowTick))))
   || !(V->descTo = TESTALLOC(V, AC_MEM_MAKE, 14, calloc(N, sizeof (*V->descTo))))
   || !(V->obuf = TESTALLOC(V, AC_MEM_MAKE, 15, malloc(1 + 1 + TagSz + 4 + PartMax + HmacSz)))
   || !(V->egrTab = TESTALLOC(V, AC_MEM_MAKE, 16, calloc(1, PSKTAB_SZ)))
   || !(V->igrTab = TESTALLOC(V, AC_MEM_MAKE, 17, calloc(1, PSKTAB_SZ))))
    goto fail;
  V->replyKept = V->rttOpen + N;
  V->replyAt = V->rowTick + 3 * N;
  /* the tables by seat carved from the block, by alignment: ints, then
   * bytes */
  V->promoted = (unsigned int *)V->tab;
  V->hwGen = V->promoted + N;
  V->hwOff = V->hwGen + N;
  V->hwPos = V->hwOff + N;
  V->pub = (unsigned char *)(V->hwPos + N);
  V->pubNext = V->pub + N * SignSz;
  V->hwApex = V->pubNext + N * SignSz;
  V->psk = V->hwApex + N * CommitSz;
  V->curIkm = V->psk + N * PSK_SIZE;
  V->floorIkm = V->curIkm + N * PSK_MASK_SIZE;
  V->hasNext = V->floorIkm + N * PSK_MASK_SIZE;
  V->hwSet = V->hasNext + N;
  /* the identity: minted here, the private data never leaving the seat */
  V->mls.h = &V->mlsPlug;
  V->mls.s = MlsS;
  V->mls.r = 0;
  V->mlsNext = V->mls;
  V->slot = SLOT_PAY;
  if (!(V->mls.r = TESTALLOC(V, AC_MEM_MAKE, 18, malloc(mlsPrSz(&V->mls))))
   || !(wa = TESTALLOC(V, AC_MEM_MAKE, 19, malloc(mlsWaSz(&V->mls)))))
    goto fail;
  V->cb->random(V->cb->ctx, V->mls.r, mlsPrSz(&V->mls));
  if (!(pubp = TESTCALL(V, AC_MEM_MAKE, 20, 0, mlsHash(&V->mls, wa)))) {
    wipe(wa, mlsWaSz(&V->mls));
    free(wa);
    goto fail;
  }
  memcpy(PUB(V, V->self), pubp, SignSz);
  memcpy(V->cur, pubp, SignSz);
  wipe(wa, mlsWaSz(&V->mls));
  free(wa);
  /* the actions one ACS call can return, read from a seat made with the
   * run's n and rounds; every link's seat is made at its launch */
  {
    struct bkr94acs *a;

    if (!(a = TESTALLOC(V, AC_MEM_MAKE, 21, calloc(1, bkr94acsSz(N - 1, CommitSz - 1, Rounds))))
     || bkr94acsInit(a, N - 1, MaxByz, CommitSz - 1, V->self, Rounds, RowPatience, Patience * INIT_SWEEPS, 0, coinFn, V, 1)
     || !(V->outMax = bkr94acsOut(a))) {
      free(a);
      goto fail;
    }
    free(a);
  }
  if (!(V->acts = TESTALLOC(V, AC_MEM_MAKE, 22, malloc(V->outMax * sizeof (*V->acts))))
   || !(V->sActs = TESTALLOC(V, AC_MEM_MAKE, 23, malloc(V->outMax * sizeof (*V->sActs)))))
    goto fail;
  /* the trees' keys after their first byte: a name's rest; a shape's
   * four bytes and the name */
  V->ahName.len = V->ahDesc.len = V->recName.len = V->liveName.len = CommitSz - 1;
  V->ahShape.len = AC_TAG_NAME - 1 + CommitSz;
  V->swPhase = SW_IDLE;
  /* the tick's own send: the tick less the host's answers and the
   * path's crossings derive adds to the step's send, or the whole tick
   * where a tick set short of them leaves none */
  V->talkUs = (S->hostMs <= (TickMs - 1) / 2 && S->delayMs <= (TickMs - 1 - 2 * S->hostMs) / K_VAL
               ? TickMs - 2 * S->hostMs - K_VAL * S->delayMs : TickMs) * 1000UL;
  V->legTalkUs = (S->hostMs <= (LegTickMs - 1) / 2 && S->delayMs <= (LegTickMs - 1 - 2 * S->hostMs) / K_LEG
                  ? LegTickMs - 2 * S->hostMs - K_LEG * S->delayMs : LegTickMs) * 1000UL;
  return (V);

fail:
  acFree(V);
  return (0);
}

/*
 * A seat, from the caller's parameters and callbacks: the parameters
 * copied and derived (acDerive), then made (make).  0 where the
 * parameters make no seat or an allocation failed, and nothing is kept.
 */
struct ac *
acInit(
  const struct acPar *par
 ,const struct acCb *cb
){
  struct ac *V;

  if (!par || !cb || !cb->chain || !cb->message || !cb->released || !cb->send || !cb->random || !cb->propose
   || !(V = calloc(1, sizeof (*V))))
    return (0);
  V->p = *par;
  V->cbs = *cb;
  V->cb = &V->cbs;
  V->self = par->self;
  DERIVE_FROM(&V->p);
  if (derive(&V->p, V->par)) {
    acFree(V);
    return (0);
  }
  return (make(V));
}

#ifdef AC_TEST
/* acInit, the harness's knobs standing where they are set, and its
 * hooks kept by pointer for the seat's life */
struct ac *
acTestInit(
  const struct acPar *par
 ,const struct acCb *cb
 ,struct acTest *t
){
  struct ac *V;

  /* the making's last site, its seat's own allocation, refused as
   * TESTALLOC would with no seat yet to carry the hook */
  if (!par || !cb || !t || !cb->chain || !cb->message || !cb->released || !cb->send || !cb->random || !cb->propose
   || (t->memOnce && !(t->memDone[AC_MEM_MAKE] & 1UL << 24) && (t->memDone[AC_MEM_MAKE] |= 1UL << 24))
   || !(V = calloc(1, sizeof (*V))))
    return (0);
  V->p = *par;
  V->cbs = *cb;
  V->cb = &V->cbs;
  V->self = par->self;
  V->test = t;
  DERIVE_KNOBS(&V->p, t);
  if (derive(&V->p, V->par)) {
    acFree(V);
    return (0);
  }
  return (make(V));
}
#endif

/* this seat's public key, the sign role's width: minted at acInit, the
 * caller publishes it */
const unsigned char *
acPub(
  const struct ac *V
){
  return (V ? V->cur : 0);
}

/*
 * One other seat's row entry, the operator's deal through the caller:
 * the pairwise secret, PSK_SIZE bytes, whose slices key the message HMAC,
 * the datagram gate and the mask, and that seat's public key; both copied, so the
 * caller may wipe its own.  0, or -1 for a seat outside 0..n-1, self,
 * one already dealt, or any after the go.
 */
int
acDeal(
  struct ac *V
 ,unsigned char seat
 ,const unsigned char *psk
 ,const unsigned char *pub
){
  const struct acPar *S;

  if (!V || !psk || !pub)
    return (-1);
  S = &V->p;
  if (V->went || seat >= N || seat == V->self || V->hasNext[seat] & 2)
    return (-1);
  memcpy(PSKROW(V, seat) + PSK_HASH_OFF, psk + PSK_HASH_OFF, PSK_HASH_SIZE);
  Kdf->kinit(KMAC(V, seat), psk + PSK_HMAC_OFF, PSK_HMAC_SIZE);
  memcpy(CURIKM(V, seat), psk + PSK_MASK_OFF, PSK_MASK_SIZE);
  memcpy(FLOORIKM(V, seat), psk + PSK_MASK_OFF, PSK_MASK_SIZE);
  memcpy(PUB(V, seat), pub, SignSz);
  V->hasNext[seat] |= 2;                /* dealt; the book's bit is 1 */
  return (0);
}

/*
 * The go: every other seat dealt, the chain's genesis -- the dealt base
 * every seat folds from, CommitSz bytes -- and the caller's clock in
 * microseconds, which acInput and acWork then carry.  The framers are
 * keyed from the rows and position 1 launches.  0, or -1 with a seat
 * undealt, a go already made, or the framers refused (memory, the seat
 * as the call found it).
 */
int
acGo(
  struct ac *V
 ,const unsigned char *genesis
 ,unsigned long nowUs
){
  const struct acPar *S;
  unsigned int e;

  if (!V || !genesis || V->went)
    return (-1);
  S = &V->p;
  for (e = 0; e < N; ++e)
    if (e != V->self && !(V->hasNext[e] & 2))
      return (-1);
  V->egrTab->self = V->igrTab->self = V->self;
  V->egrTab->p = V->igrTab->p = &V->p;
  V->egr.realloc = V->igr.realloc = frmRealloc;
  V->egr.free = V->igr.free = free;
  V->egr.dgramMax = V->igr.dgramMax = DgramMax;
  V->egr.tagSize = V->igr.tagSize = TagSz;
  V->egr.tableSize = EGR_TABLE;
  V->igr.tableSize = S->igrTable;
#ifdef AC_TEST
  if (V->test && V->test->tableSize)
    V->igr.tableSize = V->test->tableSize;
#endif
  /* the ingress table shared among the senders the gate proved, so a
   * seat that opens messages it never finishes evicts its own */
  V->igr.tagOwner = 1 + AC_TAG_SENDER;
  V->egr.dtgHashSize = V->igr.dtgHashSize = GATE_SIZE;
  /* every train's parity the table's, by its tag's byte and k, so the
   * egress gives each the class's and the ingress refuses another */
  V->egr.parity = V->igr.parity = parityCb;
  V->egr.parityCtx = V->igr.parityCtx = V;
  V->egr.leftCtx = V;
  V->egr.left = egrLeftCb;
  V->egr.dtgHashCtx = V->egrTab;
  V->egr.dtgHashSign = gateSignCb;
  V->igr.dtgHashCtx = V->igrTab;
  V->igr.tagOkCtx = V;
  V->igr.tagOk = tagOkCb;
  V->igr.dtgHashVrfy = gateVrfyCb;
  V->igr.msgMax = PartMax + HmacSz;
  /* the framers first: a refusal, memory alone, leaves the seat as the
   * call found it, to go again */
  if (!TESTCALL(V, AC_MEM_GO, 0, 0, rsecFrmEgrInit(&V->egr)))
    return (-1);
  if (!TESTCALL(V, AC_MEM_GO, 1, 0, rsecFrmIgrInit(&V->igr))) {
    rsecFrmEgrFini(&V->egr);
    return (-1);
  }
  for (e = 0; e < N; ++e) {
    V->hasNext[e] = 0;
    memcpy(V->egrTab->psk + e * PSK_HASH_SIZE, PSKROW(V, e) + PSK_HASH_OFF, PSK_HASH_SIZE);
    memcpy(V->igrTab->psk + e * PSK_HASH_SIZE, PSKROW(V, e) + PSK_HASH_OFF, PSK_HASH_SIZE);
  }
  wipe(V->psk, N * PSK_SIZE);
  memcpy(V->chain, genesis, CommitSz);
  V->lastTickUs = V->legTickUs = V->baseTickUs = V->passUs = nowUs;
  V->legTicks = 1;
  /* nothing given the framer yet: all of it has left, on this clock,
   * whatever value it starts at */
  V->egrEndUs = nowUs;
  V->went = 1;
  seat(V, EV_GO, 0, 0, nowUs);
  return (0);
}

/*
 * A datagram from the wire, the bytes the transport delivered, and the
 * clock: identity is the in-tag sender a message's HMAC verifies, never
 * where it came from.  What it completes is read, and the work
 * that leaves is done.  0, or -1 for a null seat or datagram, or one not
 * started.
 */
int
acInput(
  struct ac *V
 ,const unsigned char *dgram
 ,unsigned int len
 ,unsigned long nowUs
){
  if (!V || !dgram || !V->went)
    return (-1);
  seat(V, EV_INPUT, dgram, len, nowUs);
  return (0);
}

/*
 * The pass: the datagrams due to the caller's send, the held message to
 * the framer, the tick when due, the work.  Returns the microseconds
 * until the seat next has something due -- a datagram the framer paces,
 * an agreement's sweep, a base tick past its last, or the tick, each
 * when no pass is in hand -- 0 when a send was refused or
 * something is due now, and -1 when nothing is: a quiet seat with
 * nothing left in its framer, or one not started.  The caller calls at
 * least every tick.
 */
long
acWork(
  struct ac *V
 ,unsigned long nowUs
){
  const struct acPar *S;
  unsigned long due;
  unsigned long w;

  if (!V || !V->went)
    return (-1);
  S = &V->p;
  seat(V, EV_WORK, 0, 0, nowUs);
  if (V->aheadMore)
    return (0);
  /* the tick is due only when no pass is in hand: a tick that falls
   * inside a pass starts the next when this one ends, and a pass that
   * waits on the framer's pacing is due when its datagrams are */
  w = (unsigned long)TickMs * 1000;
  if (!V->quiet && V->swPhase == SW_IDLE) {
    due = V->lastTickUs + w;
    w = due - nowUs > ~0UL / 2 ? 0 : due - nowUs;
    /* or a live position's agreement, its next sweep */
#ifdef AC_TEST
    if (!(V->test && (V->test->tickHeld || (V->test->holdIdle && V->test->holding))))
#endif
    {
      unsigned long d;
      unsigned int i;

      if (V->sweepOld) {
        V->sweepOld = 0;
        for (V->sweepWait = 0, i = 0; i < V->nLive; ++i)
          if (!V->live[i]->acsAbandoned
           && (!V->sweepWait || LEFT(V->live[i]->sweptUs, SWEEP_US(V->live[i]), nowUs) < LEFT(V->sweepAt, V->sweepWait, nowUs))) {
            V->sweepAt = V->live[i]->sweptUs;
            V->sweepWait = SWEEP_US(V->live[i]);
          }
      }
#ifdef AC_TEST
      for (d = V->sweepWait ? LEFT(V->sweepAt, V->sweepWait, nowUs) : ~0UL, i = 0; i < V->nLive; ++i)
        TESTASSERT(V->live[i]->acsAbandoned || LEFT(V->live[i]->sweptUs, SWEEP_US(V->live[i]), nowUs) >= d);
#endif
      if (V->sweepWait && (d = LEFT(V->sweepAt, V->sweepWait, nowUs)) < w)
        w = d;
    }
  } else
    w = ~0UL;
  if (rsecFrmEgrDue(&V->egr, &due)) {
    due = due - nowUs > ~0UL / 2 ? 0 : due - nowUs;
    if (due < w)
      w = due;
  }
#ifdef AC_TEST
  /* -8, -O F: the framer held full, its datagrams due though none is in
   * it: the message held is tried again at the tick, as a full framer's
   * would be once it sent one */
  if (w == ~0UL && V->test && (V->test->holding || (V->test->frmFull && V->held)))
    w = (unsigned long)TickMs * 1000;
#endif
  if (w == ~0UL)
    return (-1);
  TESTASSERT(w <= ~0UL >> 1);           /* a due within half the clock, or a tick derive holds there */
  return (w);
}

/*
 * The caller's end of the chain: a state of this seat, which every
 * value it signs from here carries, and its reason to launch until the
 * chain ends (the fold's count, the end run).  May be called from a
 * callback.
 */
void
acEnd(
  struct ac *V
){
  if (V)
    V->ended = 1;
}

/*
 * The caller's stop: nothing more is said -- no pass, no re-send, no
 * launch -- and what the framer holds goes at its pace; acWork returns
 * none once it has.  May be called from a callback.
 */
void
acQuiet(
  struct ac *V
){
  if (V)
    V->quiet = 1;
}

/* this seat's tick count: its pass count, the clock every count here is
 * in */
unsigned int
acTicks(
  const struct ac *V
){
  return (V ? V->ticks : 0);
}

/*
 * The caller has a message to propose: with no position in hand here,
 * one launches in the work an acInput or acWork ends in, the call in
 * hand's where this comes from one of its callbacks, else the next
 * one's, once every member of the last position folded has its
 * verdict, and its input is asked of the caller (propose) where the
 * signing context leaves it a payload slot.  With
 * one in hand nothing is done and nothing is kept: its chain report is
 * where the caller learns what became of its proposal and decides what
 * to propose next.
 */
int
acAvailable(
  struct ac *V
){
  if (!V || V->ended || V->lastLink || V->quiet)
    return (-1);
  if (!V->went || V->launchDue || V->folded != V->launched)
    return (1);
  V->avail = 1;
  return (0);
}

/* the seat's counters, copied, the refusals of the ingress framer's gate
 * and of a message's HMAC among them */
void
acCounters(
  const struct ac *V
 ,struct acCounters *c
){
  const struct acPar *S;
  unsigned int i;
  unsigned int j;

  if (!V || !c)
    return;
  S = &V->p;
  *c = V->c;
  for (c->keptNow = 0, i = 0; i < V->nKept; ++i)
    for (j = 0; j < S->n; ++j)
      if (V->kept[i]->srch[j].kept && !V->kept[i]->srch[j].reported)
        ++c->keptNow;
  c->egrWaitUs = V->egr.c.wait;
  c->dgFrg = V->egr.c.frg;
  c->igrEvict = V->igr.c.evict;
  c->igrEvictFull = V->igr.c.evictFull;
  c->igrGate = V->igr.c.hash;
  c->igrShape = V->igr.c.shape;
  c->ticks = V->ticks;
}

/* what this seat counts of one other seat, by the in-tag sender or the
 * signer, copied: never of itself */
int
acSeatCounters(
  const struct ac *V
 ,unsigned char seat
 ,struct acSeatCounters *c
){
  const struct acPar *S;

  if (!V || !c)
    return (-1);
  S = &V->p;
  if (seat >= N || seat == V->self)
    return (-1);
  *c = SEATC(V, seat);
  return (0);
}

/* the parameters as derived: what the seat runs by */
const struct acPar *
acPar(
  const struct ac *V
){
  return (V ? &V->p : 0);
}

#ifdef AC_TEST
/* the records whose machines run now */
unsigned int
acTestKept(
  const struct ac *V
){
  return (V->nKept);
}

/* the framers' counters, copied */
void
acTestCounters(
  const struct ac *V
 ,struct rsecFrmEgrCtrs *ec
 ,struct rsecFrmIgrCtrs *ic
){
  if (!V)
    return;
  if (ec)
    *ec = V->egr.c;
  if (ic)
    *ic = V->igr.c;
}

int
acTestHw(
  const struct ac *V
 ,unsigned int seat
 ,unsigned int *gen
 ,unsigned int *off
 ,unsigned int *pos
 ,unsigned char *apex
){
  const struct acPar *S;

  if (!V || seat >= V->p.n || !V->hwSet[seat])
    return (0);
  S = &V->p;
  *gen = V->hwGen[seat];
  *off = V->hwOff[seat];
  *pos = V->hwPos[seat];
  memcpy(apex, HWAPEX(V, seat), CommitSz);
  return (1);
}
#endif

/*
 * Release a seat: the secrets wiped -- the private data, the mesh row,
 * the floor, every share held -- and everything freed.
 */
void
acFree(
  struct ac *V
){
  const struct acPar *S;
  unsigned int i;

  if (!V)
    return;
  S = &V->p;
  free(V->acts);
  free(V->sActs);
  if (V->mls.r) {
    wipe(V->mls.r, mlsPrSz(&V->mls));
    free(V->mls.r);
  }
  if (V->mlsNext.r) {
    wipe(V->mlsNext.r, mlsPrSz(&V->mlsNext));
    free(V->mlsNext.r);
  }
  if (V->psk)
    wipe(V->psk, N * PSK_SIZE);
  if (V->kmac)
    wipe(V->kmac, N * V->kmacSz);
  free(V->kmac);
  if (V->curIkm)
    wipe(V->curIkm, N * PSK_MASK_SIZE);
  if (V->floorIkm)
    wipe(V->floorIkm, N * PSK_MASK_SIZE);
  if (V->rec)
    wipe(V->rec, Retention);       /* the records: the shares among them */
  free(V->rec);
  ownDrop(S, V->pend);
  ownDrop(S, V->cache);
  for (i = 0; i < V->nLive; ++i)
    instFree(S, V->live[i]);
  instFree(S, V->launching);
  free(V->live);
  for (i = 0; i < V->nKept; ++i)
    instFree(S, V->kept[i]);
  free(V->kept);
  /* the held rows and the records, each tree taken apart from its
   * leaves up; the shape and description trees' nodes lie in the rows */
  {
    struct tree *t;
    struct tnod *n;
    struct tnod *p;

    for (t = &V->ahName; t; t = t == &V->ahName ? &V->recName : 0)
      for (n = t->root; n;) {
        if (n->left)
          n = n->left;
        else if (n->right)
          n = n->right;
        else {
          if ((p = n->parent)) {
            if (p->left == n)
              p->left = 0;
            else
              p->right = 0;
          }
          if (t == &V->ahName) {
            struct ahead *a;

            a = n->own;
            free(a->b);
            free(a);
          } else
            free(n->own);
          n = p;
        }
      }
  }
  free(V->q);
  free(V->ubuf);
  if (V->pbuf)
    wipe(V->pbuf, ShardMax * Threshold);
  free(V->pbuf);
  free(V->hCtx);
  free(V->rtab);
  rsecFrmEgrFini(&V->egr);
  rsecFrmIgrFini(&V->igr);
  if (V->egrTab)
    wipe(V->egrTab, PSKTAB_SZ);
  if (V->igrTab)
    wipe(V->igrTab, PSKTAB_SZ);
  free(V->egrTab);
  free(V->igrTab);
  free(V->rowTick);
  free(V->descTo);
  free(V->obuf);
  free(V->tab);
  free(V->sc);
  free(V->rttUs);
  free(V->tickNow);
  free(V->rttNum);
  free(V->rttOpen);
  free(V);
}

