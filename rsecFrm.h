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

#ifndef RSECFRM_H
#define RSECFRM_H

/*
 * rsecFrm - messages over datagrams, each message k data shards and m
 * Reed-Solomon parity shards, any k of which deliver it, m the caller's
 * rule of the message's tag and k (parity), or with none the parity a
 * declared steady loss gives k (rsecFrmParity): the same for every
 * message of one tag and k, at both ends, never chosen per message.
 * Driven by its caller: no thread, no socket, no clock.  The caller's
 * event loop owns the descriptors and the time; the framer turns bytes
 * into bytes.
 *
 * Egress and ingress are independent contexts, each owned by one
 * thread.  The caller fills the configuration fields, zeroes opaque and
 * the counters (calloc), and calls Init; Fini releases what Init and
 * the traffic allocated.  The counters are plain fields, read directly.
 *
 * Time is the caller's monotonic clock in microseconds, an unsigned
 * long that may wrap: times are compared by their difference.  A
 * message's shards at their delay as if alone, and a datagram's pace,
 * each stay within a quarter of the range (17 minutes at 32 bits), and
 * a shard due is held at the time of each Get and each Put however long
 * it waits for its turn, so a caller that calls Get at least that often
 * while something is scheduled, and once a datagram's pace after its
 * Sent, keeps every comparison within half.  An egress left idle longer
 * than the clock's range may read a pace as still running, for at most
 * its length.
 *
 * The wire-format sizes (dgramMax, tagSize, dtgHashSize) and the
 * parity, the rule or the declared loss (lossPct), must match between a
 * sender's egress and the receiver's ingress.  tableSize is per
 * direction.
 *
 * Wire format, one datagram:
 *   [frag1][frag2]...[fragN][dtgHash(dtgHashSize)]
 * One fragment:
 *   [tag][k-1][m][si][pad][shard_len_vlq(1-2)][shard_data]
 *   k-1  data shards less one, so k in 1..256 fits a byte
 *   m    parity shards, parity(parityCtx, tag, k), or with no rule
 *        rsecFrmParity(k, lossPct); k + m <= 256
 *   si   the shard's index, 0-based
 *   pad  bytes appended to the last data shard, k * ceil(L / k) - L,
 *        in [0, k - 1]
 * k, m and the shard's length are the message's alone, its length and
 * its tag, under the declaration, its first shard_len_vlq byte aside,
 * and ingress refuses any other: k is 1 for an empty message and else
 * ceil(L / rsecFrmShard), m the rule's for the tag and k, so what an
 * entry and a decode cost is the message's, never a fragment's choice
 * beyond its tag: a fragment whose tag is forged chooses its m among
 * what the rule gives any tag at its k, and costs a receiver at most
 * the largest of those.
 *   shard_len_vlq  byte0 & 0x80 == 0: byte0 (0..127); else
 *        (((byte0 & 0x7f) << 7) | (byte1 & 0x7f)) + 1 (1..16384), the
 *        1-byte form always taken below 128
 * dtgHash covers [frag1]..[fragN].
 *
 * Fragments of one TAG never share a datagram: one loss would take two
 * shards of one train.  Fragments of different tags to one address do,
 * as many as fit.
 *
 * An address is [addrlen(1)][addr(addrlen)], the transport's own frame,
 * never on the wire and under no MAC.
 *
 * One keyed tier, enabled by its size > 0, the GATE: dtgHash, one cheap
 * keyed MAC a datagram, verified before any other work, so a flood
 * without the key costs one verify.  It says only that a holder of the
 * key framed these bytes, once, and a copy of them passes.  Whether a
 * message is authentic, and whether a copy of it is worth anything, is
 * for the end that knows what it holds, so a message's own proof is
 * that caller's, inside its payload: the fragments here are carried on
 * the gate's word alone, and a delivery may be noise.
 * On ingress adr is the kernel's source address: whoever sent the
 * datagram chose it, so a verify must not select a key by it.  A verify
 * that selects its key by the tag's sender byte names that byte in
 * tagOwner, and a fragment claiming any other sender than the
 * datagram's first is refused here.
 */

/* Shard bytes a datagram carries (0 if dgramMax is too small or the
 * shard would pass 16384) */
unsigned int
rsecFrmShard(
  unsigned int /* dgramMax */
 ,unsigned int /* tagSize */
 ,unsigned int /* dtgHashSize */
);

/* The parity shards a message of k data shards leaves with at the
 * declared loss, a percent: the shards that loss expects to take, k x
 * lossPct / (100 - lossPct), rounded; 256 at 100 or more */
unsigned int
rsecFrmParity(
  unsigned int /* k */
 ,unsigned int /* lossPct */
);

/* Payload bytes the longest message carries at lossPct with no rule:
 * the most k data shards whose parity at lossPct leaves k + m within 256
 * (0 as above, or at a lossPct of 100 or more).  A caller with a rule
 * sizes its own longest message by it */
unsigned int
rsecFrmMax(
  unsigned int /* dgramMax */
 ,unsigned int /* tagSize */
 ,unsigned int /* dtgHashSize */
 ,unsigned int /* lossPct */
);

struct rsecFrmEgrCtrs {
  unsigned long wait; /* the longest a message took, its Put to its last
                       * shard Sent, microseconds */
  unsigned int msg;   /* sends whose every shard was Sent, a copy taken
                       * again each of its sends */
  unsigned int frg;   /* fragments Sent */
  unsigned int full;  /* Puts refused for a full table, a run of refusals
                       * once: the caller holds one message and Puts it
                       * again */
  unsigned int again; /* Puts not taken, and Agains answered 1: a
                       * message to the same address under the same tag
                       * still in the table with no shard gone, or taken
                       * again already */
  unsigned int anew;  /* Puts taken as a copy again: the same address and
                       * tag in the table with a shard gone, its shards
                       * once more after its last */
};

struct rsecFrmEgr {
  void *(*realloc)(void *, unsigned long);
  void (*free)(void *);
  void *dtgHashCtx;
  /* adr: the destination; src/len: every fragment's bytes */
  void (*dtgHashSign)(void *dtgHashCtx, const unsigned char *adr, unsigned char *dst, const unsigned char *src, unsigned int len);
  void *parityCtx;
  /* 0, or the parity shards of a message of k data shards (1..256)
   * under its tag, tagSize bytes: the same answer for the same tag and
   * k, the ingress's rule; a k + m past 256 refuses the message */
  unsigned int (*parity)(void *parityCtx, const unsigned char *tag, unsigned int k);
  void *leftCtx;
  /* 0, or told at a Sent that a message's last shard left with it, a
   * copy taken again each of its sends: once for every Put that
   * returned 1, the message's [addrlen][addr][tag] and the Sent's now;
   * it may call any of the egress's functions but Sent */
  void (*left)(void *leftCtx, const unsigned char *msg, unsigned long now);
  void *opaque;       /* private: Init sets it, Fini clears it */
  unsigned int dgramMax;
  unsigned int tagSize;
  unsigned int tableSize;  /* messages in flight, 1 to 4096: a message
                            * holds its place until its last shard is
                            * Sent, of its copy again where it was taken
                            * again */
  unsigned int dtgHashSize;
  unsigned int lossPct;    /* with no parity rule, the declared steady
                            * loss, a percent under 100: every message's
                            * parity, rsecFrmParity; else unread */
  struct rsecFrmEgrCtrs c;
};

/* 1, or 0 on a callback or the table size missing or past 4096, with no parity rule
 * a lossPct of 100 or more, a configuration no shard fits, or no
 * memory */
int
rsecFrmEgrInit(
  struct rsecFrmEgr *
);

void
rsecFrmEgrFini(
  struct rsecFrmEgr *
);

/*
 * Take a message: [addrlen][addr][tag][delay_us(4)][payload].
 * delay_us, big endian, is a shard's slice of the wire: shard 0 leaves
 * no earlier than now + delay_us and each after it no earlier than
 * delay_us after the Get that packed the one before it, and a
 * datagram's pace is the sum of its fragments' delays (Due).  The
 * messages with a shard due take turns leading a datagram, one fragment
 * each (Get), so a message waits on the messages ahead of it in the
 * turn, never on their bytes.  The message is copied; the caller keeps
 * its bytes.  Its k data shards leave with the parity the rule gives
 * its tag and k, or rsecFrmParity(k, lossPct).
 * A tag is unique among the messages in flight, and its bytes are one
 * message's: a message to the same address under the same tag as one
 * still in the table is that one.  While none of its shards has left
 * it is still to go, and the Put is not taken.  Once one has, what
 * left may have reached the receiver, which eats the rest of that
 * train as its stragglers; so the Put is a new send, the copy again,
 * its shards once more from the first a delay after its last, in its
 * place in the table, so the two trains under the tag never interleave
 * and the receiver meets a repeat, which ends its train (ingress,
 * below).  A reply exists to make a fresh arrival, and folded into a
 * copy already leaving it would be that copy's stragglers.
 * Returns 1 taken, or taken as the copy again (anew); 2 the same address
 * and tag still in the table with no shard gone, or taken again
 * already, not taken; 0 the table is full, nothing taken -- hold it and
 * Put it again after a Sent; -1 refused and dropped: malformed, past 256
 * shards, or its k + m past 256, before the table is looked at; or, a
 * place free, a schedule past a quarter of the clock, or no memory.
 */
int
rsecFrmEgrPut(
  struct rsecFrmEgr *
 ,const unsigned char *  /* the message */
 ,unsigned int           /* its length */
 ,unsigned long          /* now */
);

/*
 * 1 when a message to the address under the tag is still in the table
 * with no shard gone, or taken again already, the table check a Put of
 * it makes, and counted as that Put's (again); else 0, a copy with a
 * shard gone among it, which a Put takes again.  Only the message's
 * [addrlen][addr][tag] is read: a caller asks before it pays for the
 * rest of a message it may have Put before, and pays for none the table
 * still holds unsent.
 */
int
rsecFrmEgrAgain(
  struct rsecFrmEgr *
 ,const unsigned char *  /* [addrlen][addr][tag] */
);

/*
 * 1 when a message to the address under the tag is still in the table,
 * a shard of it gone or none; else 0.  Counts nothing.  What has not
 * all left is still arriving, so the want of an answer to it says
 * nothing, and a caller repeating only for that want asks this; one that
 * means a copy to arrive again asks rsecFrmEgrAgain.
 */
int
rsecFrmEgrHas(
  const struct rsecFrmEgr *
 ,const unsigned char *  /* [addrlen][addr][tag] */
);

/*
 * 0 nothing to send; else 1 and the time the next datagram may leave:
 * the later of the earliest any message's next shard may leave and the
 * last Sent plus the sum of the delays packed into that datagram,
 * capped at a quarter of the clock.  A datagram got and not yet Sent is
 * due at once: the caller waits for its socket to take it, not for the
 * clock.
 */
int
rsecFrmEgrDue(
  struct rsecFrmEgr *
 ,unsigned long *        /* out: when */
);

/*
 * The datagram due at now, [addrlen][addr][wire], and its length; 0
 * when none is.  It leads with the next shard of the message whose turn
 * it is among those with one due at now, packs the next shard of every
 * other due at now to the same address that fits, and passes the turn
 * to the message after the first; a message packed in another's
 * datagram may lead its own in the same round of turns.  The same
 * datagram comes back from every Get until rsecFrmEgrSent: a send that
 * would block (EAGAIN, or ENOBUFS where a kernel pushes back so) leaves
 * it here, to Get again when the socket can take it.
 */
unsigned int
rsecFrmEgrGet(
  struct rsecFrmEgr *
 ,unsigned long          /* now */
 ,const unsigned char ** /* out: the datagram */
);

/* The datagram from Get left at now: it is released, its pace starts,
 * and a message whose last shard it carried frees its slot, or, taken
 * again while it left, starts over at its first shard a delay on.  A
 * send that failed for any reason but the socket's push back is the
 * network's loss: Sent all the same */
void
rsecFrmEgrSent(
  struct rsecFrmEgr *
 ,unsigned long          /* now */
);

struct rsecFrmIgrCtrs {
  unsigned int frg;   /* fragments parsed */
  unsigned int hash;  /* datagram GATE failures, a fragment claiming another
                       * sender among them */
  unsigned int shape; /* fragments of a geometry no egress derives, its
                       * parity among it, or past
                       * msgMax; or that do not parse -- k + m past 256, an
                       * index past k + m, a shard size or a shard past the
                       * datagram -- which end their datagram */
  unsigned int dup;   /* duplicate fragments */
  unsigned int late;  /* fragments after their message was delivered, at
                       * indices its train had not seen: its stragglers,
                       * and a new send's before its first repeat, not
                       * asked */
  unsigned int refused;    /* fragments refused from their tag: the caller's
                            * answer (tagOk), or its train's mark */
  unsigned int refusedMsg; /* of those, the caller's answers: one a train,
                            * one more each send that repeats an index at
                            * its mark, and one more each time an
                            * unmarked train is asked again */
  unsigned int msg;   /* messages delivered */
  unsigned int dcd;   /* of those, by Reed-Solomon decode */
  unsigned int evict; /* incomplete messages evicted, or whose decode the
                       * context's memory refused: a loss each */
  unsigned int evictFull; /* of those, by a new tag on a full table */
  unsigned int unmarked;  /* refusals left without a mark: none made, the
                           * table full of trains in flight or delivered with
                           * fragments still to come, or no memory; or a
                           * mark given up before its train's fragments had
                           * all come: the next of them is asked again */
  unsigned int repeat; /* fragments at an index their delivered train or
                        * mark held already, before all k + m of its
                        * fragments had come: a new send, which ends it
                        * (asked and delivered again), or the network's
                        * duplicate, or a replay through the gate */
};

struct rsecFrmIgr {
  void *(*realloc)(void *, unsigned long);
  void (*free)(void *);
  void *dtgHashCtx;
  /* adr: the kernel's source; mac: the dtgHash on the wire; src/len:
   * every fragment's bytes; non-zero accepts */
  int (*dtgHashVrfy)(void *dtgHashCtx, const unsigned char *adr, const unsigned char *mac, const unsigned char *src, unsigned int len);
  void *parityCtx;
  /* 0, or the egress's rule: a fragment whose m is not the rule's for its
   * tag and k is refused */
  unsigned int (*parity)(void *parityCtx, const unsigned char *tag, unsigned int k);
  void *tagOkCtx;
  /* 0, or asked once a train, of the first of its fragments past the
   * gate and its geometry with no train under its tag here, its tag and
   * that fragment's index; 0 refuses it before any reassembly or
   * decode, the caller's say that its message would move nothing, and
   * the train's other fragments with it, unasked, whatever the caller
   * would say of them by then, in whatever order they come, a re-send
   * under its tag among them until its first fragment at an index the
   * mark holds, which ends the mark and is asked again (below): one
   * answer a send, while its mark stands (unmarked) */
  int (*tagOk)(void *tagOkCtx, const unsigned char *tag, unsigned int si);
  void *opaque;       /* private: Init sets it, Fini clears it */
  unsigned int dgramMax;
  unsigned int tagSize;
  /* 0, or the longest message a sender may frame: a fragment implying more
   * is refused before any entry */
  unsigned int msgMax;
  /*
   * Reassemblies in flight, and the marks of trains refused.  A delivered
   * entry stays to eat its train's stragglers, and a mark to refuse them,
   * until k + m distinct fragments of the train have come or a fragment at
   * an index it holds already: a send carries each index once, so honestly
   * a repeat can only be a new send's, and the train ends there (repeat),
   * that fragment the first of a new train, asked and delivered again.  So
   * a re-send under the same tag is asked and delivered again at its first
   * fragment that repeats an index, at worst one ask a send; its fragments
   * before that, at indices the first train has not seen, are that train's,
   * eaten as its stragglers or refused by its mark.  A train whose k + m
   * fragments have all come leaves nothing here, so at m = 0 every send of
   * a train of one fragment is asked and delivered.  In a train in flight a
   * fragment at an index it holds is a duplicate (dup), and a re-send's
   * other fragments fill it.  The costs: a datagram the network duplicates,
   * or one replayed through the gate, delivers its message once more at
   * each fragment at an index its train holds, a caller's input it absorbs
   * as any copy (ABAP: at worst one reply each, at its sender's rate).  A
   * tag's fragments are one train's whatever their bytes: different bytes
   * under a tag whose train still has an entry are mixed into that train,
   * or eaten with it.  A new tag on a full table evicts first the mark
   * least recently fed, then the entry least
   * recently fed, a delivered one first, which costs nothing, then one in
   * flight; a fragment whose k, m, shard size or padding differ from its
   * tag's entry evicts that entry.  An evicted entry not yet delivered is a
   * loss; an evicted mark leaves its train unmarked.  On a full table a
   * mark takes the room of another mark alone, never of a train that can
   * still use its entry, and a train of one fragment needs none.  No clock
   * enters.
   */
  unsigned int tableSize;
  /*
   * 0, or 1 + the offset of the tag byte that names the fragment's
   * sender, the byte the gate selects its key by: every fragment of a
   * datagram must name the first's, and a new tag on a full table
   * evicts the entry least recently fed of the sender holding the most
   * entries, its own where it ties for the most, a delivered one first
   * as above; a mark is charged to no sender.  A sender that opens
   * reassemblies faster than it completes them takes the table from
   * nobody but itself.
   */
  unsigned int tagOwner;
  unsigned int dtgHashSize;
  unsigned int lossPct;    /* the egress's, with no parity rule: a fragment
                            * whose parity is not rsecFrmParity(k,
                            * lossPct) is refused; else unread */
  struct rsecFrmIgrCtrs c;
};

/* 1, or 0 on a callback or the table size missing, tagOwner past the
 * tag, with no parity rule a lossPct of 100 or more, or no memory */
int
rsecFrmIgrInit(
  struct rsecFrmIgr *
);

void
rsecFrmIgrFini(
  struct rsecFrmIgr *
);

/*
 * Take a datagram from adr.  What it completes and what it evicts wait
 * for Get, in the order they happened.  A datagram longer than dgramMax
 * or shorter than one fragment is not of this wire: dropped, uncounted;
 * receive into dgramMax + 1 bytes, so one cut at dgramMax is seen as
 * longer.
 * Returns 1; 0 when what the last Put left has not all been got --
 * nothing is taken.
 */
int
rsecFrmIgrPut(
  struct rsecFrmIgr *
 ,const unsigned char *  /* adr: [addrlen][addr], the kernel's source */
 ,const unsigned char *  /* the datagram */
 ,unsigned int           /* its length */
);

/*
 * The next of what the last Put left, the caller's to release with the
 * context's free; 0 when none is left.
 *   a message  [addrlen][addr][tag][0][payload]
 *   a loss     [addrlen][addr][tag][received]: received above 0, no
 *              payload, the fragments the entry held, a byte's worth:
 *              short of k, or k with a parity shard among them
 * addr is the source of the entry's first fragment.
 */
unsigned char *
rsecFrmIgrGet(
  struct rsecFrmIgr *
 ,unsigned int *         /* out: its length */
);

#endif /* RSECFRM_H */
