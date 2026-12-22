/*
 * agreementChain - the harness's interface to a seat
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

#ifndef ACTEST_H
#define ACTEST_H

/*
 * The harness's interface to a seat: the hooks a test attacks a seat
 * through, the knobs that stand in for a derivation, and the framers'
 * counters, defined with AC_TEST and in no deployment; and the names
 * they speak in, the wire's tag, its parts, the dealer's fault classes,
 * the parameters by name and the sizes both count by, which ac.c reads
 * here in every build and no deployment's caller needs.  ac.h is the
 * seat; this is what a test needs beside it.
 */

#include "ac.h"
#include "rsecFrm.h"

/*
 * The wire's tag, the bytes that name a message, which the head comment
 * of ac.c states (THE WIRE) and the test hooks see: Bracha's (p, k) tag
 * raised to the chain, [byte][ba][round][initiator][sender][name].
 * The byte: the kind in bits 0-1, the BA value or a part in 2-3, the
 * class (AC_CLS_*, ac.h) in 4-5, a READY's two annotations in 6-7.  The
 * name is the position's name, the chain hash before it, commitSz bytes.
 * On a recover leg, class 3, the round byte names its returner.
 */
#define AC_TAG_BA     1
#define AC_TAG_ROUND  2
#define AC_TAG_INIT   3
#define AC_TAG_SENDER 4
#define AC_TAG_NAME 5
#define AC_TAG_SIZE(commitSz) (5 + (commitSz))
#define AC_TAG_BYTE(cls, kind, value) (((cls) << 4) | ((value) << 2) | (kind))
#define AC_TAG_KIND(b)   ((b) & 3)
#define AC_TAG_VALUE(b)  (((b) >> 2) & 3)
#define AC_TAG_CLASS(b)  (((b) >> 4) & 3)
#define AC_TAG_ANN(b)    ((b) >> 6)
#define AC_TAG_ANN_SHIFT 6
/* the sidecars beside an INITIAL, bits 2-3 of a BESIDE's tag byte: the
 * sign and the data, on classes 1 and 2 */
#define AC_PART_SIGN   0
#define AC_PART_DATA   1
#define AC_PART_DESC   2                /* class 3 alone: the link's
                                         * description beside a recover leg */

/* the fault classes a test build's dealer can commit (fault) */
#define AC_FAULT_SHARD   1
#define AC_FAULT_SHARE   2
#define AC_FAULT_GEOM    3
#define AC_FAULT_CT      4
#define AC_FAULT_SALT    5
#define AC_FAULT_PAD     6
#define AC_FAULT_TWOFACE 7
#define AC_FAULT_SPLIT   8
#define AC_FAULT_BOTH    9          /* a shard of one leaf and a share of another */
#define AC_FAULT_TWOSLOT 10         /* one apex signed at two slots */
#define AC_FAULT_REUSE   11         /* the second payload signed at the first's slot */
#define AC_FAULT_BELOW   12         /* the third payload signed at the first's slot, below the second's */
#define AC_FAULT_POOLS   13         /* a second value for the first payload's position, at the next slot
                                     * (at the same slot under -f 13:o, poolSame):
                                     * its (initial, v) to seats 0..t-1 beside the first's unit, its sign
                                     * part to seat t ahead of the first's (initial, v) */
#define AC_FAULT_TWOKEY  14         /* the second payload's header signed by the successor too, at its
                                     * slot, over the value under the successor's key: to seat 0 */
#define AC_FAULT_SLOTZERO 15        /* the payload's apex signed at slot 0 too, the rotation's: to seat
                                     * 0 in the payload's shape, its (initial, v) kept from seat 0 */
#define AC_FAULT_BOOK    16         /* a second rotation of the first context, under another successor,
                                     * in the first payload's place, presented once */
#define AC_FAULT_AGAIN   17         /* the first context's rotation presented again, the same successor
                                     * at slot 0, in the first payload's place */
#define AC_FAULT_EMPTY   18         /* its first payload's message let go and the payload dispersed all
                                     * the same: the empty message, which an honest seat says as a noop */
/* the five signing faults, dealt to seat 0 alone */
#define AC_FAULT_SIGNING(f) ((f) == AC_FAULT_TWOFACE || (f) == AC_FAULT_SPLIT || (f) == AC_FAULT_TWOSLOT \
                          || (f) == AC_FAULT_TWOKEY || (f) == AC_FAULT_SLOTZERO)
/* the two that spend slot 0 on the payload's apex and never rotate */
#define AC_FAULT_SLOT0(f) ((f) == AC_FAULT_TWOFACE || (f) == AC_FAULT_SLOTZERO)
/* the three whose second apex is counted to the dealer past its signature */
#define AC_FAULT_OWNAPEX(f) ((f) == AC_FAULT_POOLS || (f) == AC_FAULT_TWOKEY || (f) == AC_FAULT_BOOK)
/* the two spent-slot faults: every unit the dealer deals is good, one
 * payload is signed at a slot its subsets already took */
#define AC_FAULT_SPENT(f) ((f) == AC_FAULT_REUSE || (f) == AC_FAULT_BELOW)

/* the paths this seat's memory refusing takes, each its sites numbered
 * in source order (TESTCALL, ac.c): an allocation, or a library's call
 * this seat takes the failure of as its memory's, whatever refused
 * below.  Under memOnce the test build fails each site not yet marked
 * in memDone the first time it is reached, as the call failing would,
 * and each path's recovery runs; a site marked before is never refused,
 * so marking all but one refuses that one alone, and memAgain refuses
 * that one again at its next memAgain reaches.  The last two are the
 * seat's making (acTestInit: 0, nothing kept) and its go (acGo: -1, the
 * seat as the call found it, to go again) */
#define AC_MEM_COPY    0                /* a position's reply budget: the reply lost, asked again */
#define AC_MEM_Q       1                /* the hand-back queue: what the seat says itself */
#define AC_MEM_UNIT    2                /* a unit's part held or checked: refused, re-sent */
#define AC_MEM_LAUNCH  3                /* a launch: taken again at the next call */
#define AC_MEM_ROT     4                /* the successor's tree at a rotation */
#define AC_MEM_SIGN    5                /* a noop's signature */
#define AC_MEM_DIST    6                /* a payload's distribution */
#define AC_MEM_ROW     7                /* a row's kept position or leg: its sender brings it again */
#define AC_MEM_AHEAD   8                /* a row held ahead of its name */
#define AC_MEM_OWN     9                /* this seat's own legs, its record, its value alone */
#define AC_MEM_ASM     10               /* a member's search: owed, tried again */
#define AC_MEM_PUT     11               /* the egress framer's room: the send in hand
                                         * dropped, counted, the sweep's to bring again */
#define AC_MEM_MAKE    12               /* the seat's tables, identity and actions */
#define AC_MEM_GO      13               /* the two framers */
#define AC_MEM_PATHS   14

/* the parameters by name, S the struct acPar in hand, as ac.c and the
 * harness both read them */
#define N            (S->n)
#define MaxByz       (S->t)
#define Threshold    (S->T)
#define Shard        (S->shard)
#define TickMs       (S->tickMs)
#define LegTickMs    (S->legTickMs)
#define BaseTickMs   (S->baseTickMs)
#define Patience     (S->patience)
#define RowPatience  (S->rowPatience)
#define Rounds       (S->rounds)
#define Abandon      (S->abandon)
#define Retention    (S->retention)
#define RecMax       (S->recMax)
#define MlsS         (S->mlsS)
#define DgramMax     (S->dgramMax)
#define BwLimit      (S->bwLimit)
#define ShardDelayUs (S->shardDelayUs)
#define CommitSz     (S->commitSz)
#define CommitH      (S->commitH)
#define SignSz       (S->signSz)
#define SignH        (S->signH)
#define KdfSz        (S->kdfSz)
#define KdfMax       (S->kdfMax)
#define HmacSz       (S->hmacSz)
#define SigLen       (S->sigLen)
#define PfSz         (S->pfSz)
#define MsgMax       (S->msgMax)
#define UnitFixed    (S->unitFixed)
#define ShardMax     (S->shardMax)
#define PartMax      (S->partMax)
#define Commit       (S->commit)
#define Sign         (S->sign)
#define Kdf          (S->kdf)
/* a bitmap's bytes, a bit a seat */
#define BITS(n)      (((n) + 7) / 8)
/* IPv4 and UDP: the wire carries them beside every datagram */
#define IPUDP_HDR    28
/* a signing context's first payload slot, after its rotation's */
#define SLOT_PAY     1

/*
 * The hooks and the knobs.  The two message filters see each message as
 * it leaves and as it arrives: the ingress filter answers non-zero to
 * let it pass; the egress filter is told the position the message is
 * of, by the seat's count, 0 for a record's re-send past the live
 * window, and answers the payload length to send, which may be 0, or -1
 * to drop it, and may rewrite the tag and the payload's bytes, which
 * are then authenticated as the seat's own word -- a Byzantine seat
 * says what it likes under its own key, while what it feeds itself never
 * crosses the hook; badMac, while set, every message of this seat's
 * under a proof that fails, and noMac with none, each the egress
 * filter's to set per message; seen is told what the seat holds of a
 * recover leg as it comes to hold it; tickHeld, while set, holds the
 * seat's tick, and with it every count, its egress and arrivals going
 * on; a
 * dealer's fault, a laggard's hold, the memory's refusals and -8's full
 * framer act inside the seat.  A knob set stands where
 * the derivation would: the inter-shard pacing (-1 derives it, 0 is
 * refused), the tick, the patience and the round ceiling (0 derives
 * each).
 */
struct acTest {
  void *ctx;
  int (*egress)(void *, unsigned int inst, unsigned char dest, unsigned char *tag, unsigned char *payload, unsigned int len);
  int (*ingress)(void *, const unsigned char *tag, const unsigned char *payload, unsigned int len);
  /* what this seat holds of a recover leg of s's, under the position's
   * name: 1 the leg's INITIAL of x fed, 2 x's unit held at s's leaf
   * (s's own when x is s), 4 s's description held */
  void (*seen)(void *, const unsigned char *name, unsigned int s, unsigned int x, unsigned int what);
  long shardDelayUs;
  unsigned long memDone[AC_MEM_PATHS];  /* -O m: the sites refused or never to be, a bit a site, by path */
  unsigned long ringEnd;                /* -M :ek: 0, or 1 + k: this seat's first record
                                         * placed to end k bytes before the retention's
                                         * end, the ring left to wrap past it alone */
  unsigned long ringStart;              /* -M :start: 0, or the offset this seat's first
                                         * record is placed at, the retention wrapping
                                         * right after it, as a record too long for the
                                         * room past a shorter one leaves it */
  unsigned int tickMs;                  /* the tick; 0: derived.  Set, the parity's
                                         * cadence of classes 0, 1 and 3 too, where a
                                         * seat derives it from its first pass's */
  unsigned int legTickMs;               /* the exchange legs' cadence; 0: derived from the
                                         * physics, raised to the tick, tickMs set or not;
                                         * set, a tick at least or the derive refuses, and
                                         * the parity's cadence of class 2 */
  unsigned int baseTickMs;              /* the base tick; 0: derived from the
                                         * physics, the tick at most */
  unsigned int patience;                /* the patience, in re-sends: a round's in base
                                         * ticks and one more, step 2's ceil(tick / base)
                                         * + 1 base ticks each */
  unsigned int rounds;
  unsigned int fault;
  unsigned int badMac;
  unsigned int noMac;
  unsigned int lag;
  unsigned int lose;                    /* -z l: this seat's (initial, v) of its value, its unit
                                         * beside it, said once to each other seat and lost */
  unsigned int lost;                    /* the sends lost so */
  unsigned int refuse;                  /* 1 + the member whose search this seat's memory refuses
                                         * until its position's end keeps it, or 0 */
  unsigned int refuseAt;                /* where: 0 the search's buffers, 1 the pool's */
  int refuseEver;                       /* and past the keeping too: the member kept
                                         * here unreported to the seat's stop */
  int tagAudit;                         /* -l: the framer refuses nothing, and each
                                         * arrival is held to what it would have refused */
  int tagPredict;                       /* this arrival would have been */
  int tagMoved;                         /* and it drew a reply here */
  unsigned int tagPred;                 /* -l: arrivals it would have refused */
  unsigned int tagBad;                  /* of those, ones proved or replied to here */
  unsigned int memOnce;                 /* -O m: each memory site refused at its first reach */
  unsigned int memAgain;                /* -O m:p:k:r: the reaches left of r more refusals of site
                                         * k of path p, past its first */
  unsigned int memAgainP;               /* that path */
  unsigned int memAgainK;               /* and site */
  unsigned int tableSize;               /* -L :n: 0, or the ingress framer's table, n entries,
                                         * in place of igrTable, its floor or not */
  unsigned int qCap;                    /* -O q:n: 0, or the hand-back queue's first room, n entries */
  unsigned int keptFirst;               /* -O k:n: 0, or the kept table's first room, n entries */
  unsigned int hufShort;                /* -O h:k: 0, or k: every distribution's stream past its
                                         * first room, and the k-th proposal's given none */
  unsigned int hufAsked;                /* -O h:k: the proposals checked */
  unsigned int left;                    /* positions whose machines this seat let go,
                                         * each to its record, in order */
  unsigned int holdKept;                /* -8: the framer full while the send in hand is
                                         * a kept assembly's, its record the retention's
                                         * oldest, and another is kept */
  unsigned int sayPast;                 /* a faulty seat's, what a correct seat stops saying to
                                         * a seat past it said on: 1 its recover legs' units,
                                         * 2 its exchange legs' and left-out value's */
  unsigned int holdIdle;                /* -O H: -8's hold taken between passes too,
                                         * the kept assembly's send in hand whether or
                                         * not it has more recipients, and no pass
                                         * while it holds, the ticks counted */
  unsigned int holdOff;                 /* -8: the harness's end of the hold */
  unsigned int tickHeld;                /* while set, no tick: no sweep, no count; the egress and arrivals go on */
  unsigned int letGoHeld;               /* -O L: while set, no agreement at its count is
                                         * let go where another seat's recover leg has a
                                         * machine: arrivals meet it past its count and before its
                                         * let-go, as one landing between a pass's last
                                         * sweep and the work after it does */
  unsigned int letGoWaits;              /* -O L: let-gos so deferred, one a work entry */
  unsigned int frmFull;                 /* -O F: while set, the framer full, as a burst
                                         * on the seat's uplink leaves it: no Put asked,
                                         * the message held for a later one */
  unsigned int frmHeld;                 /* -O F: Puts so not asked */
  unsigned int holding;                 /* -8: the framer held so now */
  unsigned int heldGone;                /* -8: sends in hand dropped, their record let go */
  unsigned int keptInHand;              /* -O H: a kept position its send in hand alone
                                         * kept from being let go, between passes */
  unsigned int dealtAt;                 /* -f 11, 12, 13, 15, 16: the instance it was dealt at */
  unsigned int dealt;                   /* -f 7, 8, 10, 11, 12, 13, 14, 15, 16: the fault's
                                         * second signature was made and dealt */
  unsigned int slotKind;                /* -f 15: sign parts refused as a kind its slot
                                         * is not, slot 0 the rotation's and no other's */
  unsigned int descAt;                  /* -b 64: descriptions refused, and counted, a
                                         * bit a check: 1 bits past n, 2 the length,
                                         * 4 another subset, 8 a member's value */
  unsigned int sigShape;                /* sign parts refused, and counted, for their
                                         * signature's structure, before any value
                                         * is computed */
  unsigned int unprovedAt;              /* the re-sends met unproved where a proved one
                                         * would move the leg, a bit a site: 1 a recover
                                         * leg's INITIAL, 2 its unit's part, 4 its
                                         * description, each where the leg is whole and
                                         * its BESIDE unfed; 8 a recover leg's INITIAL
                                         * at the leg's abandon count */
  unsigned int rcvAgain;                /* a recover leg's INITIAL from its initiator at
                                         * this seat's machine of it at its count, at a
                                         * live position, proved or not */
  unsigned int rcvAgainLive;            /* of those, proved and the machine started
                                         * again: the position unfolded here or its
                                         * agreement not let go */
  unsigned int rcvAgainLate;            /* of those, at a position folded with its
                                         * agreement let go: the count final */
  unsigned int rcvAgainHeld;            /* of those, at a position folded with its
                                         * agreement at its count and not let go */
  unsigned int recDataNone;             /* data parts asked of a record that holds their
                                         * member as a noop or rotation, with none */
  unsigned int legUnderOther;           /* a unit's copy at a recover leg fed its INITIAL
                                         * under another value, the description held */
  unsigned int recValOther;             /* recover legs' INITIALs refused at a record
                                         * holding another value for their X */
  unsigned int valOther;                /* -f 14: verified sign parts refused as not
                                         * the value accepted for their signer */
  unsigned int booked;                  /* -f 16: verified rotations refused from the
                                         * book: a context whose successor it installed */
  unsigned int descHeld;                /* -0: past this many said, a description
                                         * alone waits, owed, until a record is let go
                                         * under one */
  unsigned int descGone;                /* descriptions owed whose record was let go */
  unsigned int legReplaced;             /* sign parts on a leg under its (initial, v)
                                         * that replaced one held under another apex */
  unsigned int offReplaced;             /* sign parts under the (initial, v) that replaced
                                         * one under another apex at the same offset */
  unsigned int searchOther[2];          /* the fold's (0) and the reports' (1) searches
                                         * of the exchange store passing a sign part
                                         * under another apex */
  unsigned int stoppedUnfolded;         /* value broadcast rows counted stopped: at a
                                         * position let go at its count, unfolded */
  unsigned int heldOther;               /* -f 13: units held under the value accepted
                                         * for their signer, another (initial, v) held */
  unsigned int ringPlaced;              /* -M :start: the first record placed there */
  unsigned int poolWhole;               /* -f 13:w: the second value's data part after its sign
                                         * part to seat t, its unit whole there */
  unsigned int poolSame;                /* -f 13:o: the second value signed at the first's
                                         * slot, not the next */
  unsigned int walkWrap;                /* the seat's first copy's room walk stepping to
                                         * the retention's start where the step decides:
                                         * the wrap met inside the room, or the room
                                         * going on from the start */
  unsigned int walkEnd;                 /* a copy's room walk stepping past the
                                         * retention's end to its start, any copy's */
  unsigned int qGrown;                  /* the hand-back queue grown, in any run (-O q:n's judge) */
  unsigned int keptGrown;               /* the kept table grown past its first room, in any
                                         * run (-O k:n's judge) */
  unsigned int keptGrownLeave;          /* of those, at a leaving (its assembly kept
                                         * with its record), not at a late arrival
                                         * building a record's kept instance */
  unsigned int dataBeside;              /* a data part refused beside a rotation's or a
                                         * noop's sign part held, before its proof */
  unsigned int unlikeHeld[2][2];        /* a data part where one unlike it is held,
                                         * before its proof: [0] a value broadcast's
                                         * (X's recover leg of its own value too), [1]
                                         * an exchange's; [][0] its length differs,
                                         * [][1] its bytes */
  unsigned int replySkipped;            /* a leg's reply owed when the leg is at its
                                         * count, passed over at the egress */
  unsigned int remakeInHand;            /* a recover leg's machine freed to be made
                                         * again while a send stands in hand */
  unsigned int letGoStep;               /* a pass's agreement step ended, or its next
                                         * sweep not asked, where its agreement was let
                                         * go inside the pass */
  unsigned int letGoHand;               /* an agreement let go at its count (not the
                                         * ceiling) with a send of it in hand or its
                                         * message held for the framer: the rest goes
                                         * unsaid, a quiet seat's too */
  unsigned int letGoOwed;               /* first sends and replies owed, each kind a
                                         * send, cleared at their agreement's let-go */
  unsigned int saidFalse;               /* such a one under a proof that fails, so none */
  unsigned int saidAgain;               /* a description said again, T seats' held under
                                         * its name: a reason to launch */
  unsigned int pastFirst;               /* of the units not said, the returner past them
                                         * (legPast), those never said before */
  unsigned int ownPast;                 /* a recover leg of this seat's own value re-sent
                                         * its unit, the returner past the position */
  unsigned int outPast;                 /* of the INITIALs not said again (unitPast), this
                                         * seat's value's, the subset having left it out */
  unsigned int firstPast;               /* INITIALs of exchange legs said a first time to a
                                         * seat past the position */
  unsigned int owedPast;                /* INITIALs of this seat's value said again to a seat
                                         * past the position, the subset holding it */
  unsigned int drained;                 /* ticks that found the framer empty, and no position
                                         * counting a message in it */
  unsigned int sweptSoon[3];            /* sweeps sooner than their cadence, by the test's
                                         * own clock marks: an agreement's under a base tick
                                         * after its last; a leg's, and a unit's re-send after
                                         * it last left, under the cadence less its own send */
  unsigned int goneN;                   /* units' messages that left, and the last of them */
  struct {
    unsigned long at;
    unsigned char key[16];
    unsigned char cls;
    unsigned char x;
    unsigned char to;
  } gone[512];
  unsigned int sweptAgain[4][4];        /* messages a sweep said again with the last copy
                                         * still leaving, so before the want of a word
                                         * on it says anything: by
                                         * class and kind */
  unsigned char rcvAgainFrom[AC_SEATS / 8]; /* rcvAgain's initiators, a bit a seat */
};

/* acDerive, the knobs standing where they are set */
int acTestDerive(struct acPar *, const struct acTest *);

/* acInit, the knobs standing where they are set, and the hooks kept by
 * pointer for the seat's life, or 0 for none */
struct ac *acTestInit(const struct acPar *, const struct acCb *, struct acTest *);

/* the parity shards and the inter-shard pacing a message of payLen
 * bytes, its proof with it in at most 256 shards, leaves with under a
 * tag whose first byte is byte, from derived parameters and the knobs
 * they were derived at: the parity a seat acTestInit made of them
 * derives (acParity), its classes' cadences the knobs' tickMs and
 * legTickMs where they are set, and one datagram's wire time at the
 * bandwidth, in microseconds.  0, or -1 where they make no seat or
 * payLen passes 256 shards */
int acTestPace(const struct acPar *, const struct acTest *, unsigned char byte, unsigned int payLen, unsigned int *m,
               unsigned long *d);

/* the framers' counters, copied into those not null */
void acTestCounters(const struct ac *, struct rsecFrmEgrCtrs *, struct rsecFrmIgrCtrs *);

/* the records whose machines run now */
unsigned int acTestKept(const struct ac *);

/* whether a signer's high water is set here and, when it is, its
 * context, signing offset, position and apex (commitSz bytes) */
int acTestHw(const struct ac *, unsigned int seat, unsigned int *gen, unsigned int *off, unsigned int *pos, unsigned char *apex);

#endif /* ACTEST_H */
