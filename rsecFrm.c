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

#include <string.h>
#ifdef AC_TEST
#include <assert.h>
#endif
#include "rsec.h"
#include "rsecFrm.h"

/* a rule the framer's own checks make true, asserted in the test build */
#ifdef AC_TEST
#define TESTASSERT(e) assert(e)
#else
#define TESTASSERT(e) ((void)0)
#endif

/* a after b on a clock that wraps; a message's shards alone and a pace
 * each stay within a quarter of its range, and a shard due is held at
 * each Get and Put, so for a caller that calls as the header says every
 * pair compared is within half */
#define AFTER(a, b) ((b) - (a) > ~0UL / 2)
#define QUARTER (~0UL / 4)

/*
 * A fragment's fixed overhead: [k-1][m][si][pad], a VLQ of at most 2,
 * and the tag and the gate.  A minimal fragment, a 1-byte VLQ and no
 * shard, is one less.
 */
unsigned int
rsecFrmShard(
  unsigned int dgramMax
 ,unsigned int tagSize
 ,unsigned int dtgHashSize
){
  unsigned int overhead;

  overhead = tagSize + dtgHashSize + 6;
  if (dgramMax <= overhead
   || dgramMax - overhead > 16384)
    return (0);
  return (dgramMax - overhead);
}

unsigned int
rsecFrmParity(
  unsigned int k
 ,unsigned int lossPct
){
  if (lossPct >= 100)
    return (256);
  return ((k * lossPct + (100 - lossPct) / 2) / (100 - lossPct));
}

unsigned int
rsecFrmMax(
  unsigned int dgramMax
 ,unsigned int tagSize
 ,unsigned int dtgHashSize
 ,unsigned int lossPct
){
  unsigned int s;
  unsigned int k;

  if (!(s = rsecFrmShard(dgramMax, tagSize, dtgHashSize))
   || lossPct >= 100)
    return (0);
  /* at one shard the parity is at most 99, so k ends at 1 or more */
  for (k = 256; k + rsecFrmParity(k, lossPct) > 256; --k);
  return (k * s);
}

/*
 * Egress.  A slot holds a message's k + m shards, each a fragment ready
 * but for the gate, stride bytes apart:
 *   [addrlen][addr][tag][k-1][m][si][pad][shard_len_vlq][shard_data]
 * Its shards leave in order, each no earlier than a delay after the Get
 * that packed the one before it, the first a delay after the Put (at);
 * the slots with a shard due take turns from a cursor leading a
 * datagram, one fragment each, so what a message waits is the messages
 * ahead of it in the turn, never their bytes.  Each Get and each Put
 * brings an at already past to now.
 */
struct egrEnt {
  unsigned char *work;  /* 0: a free slot */
  unsigned long delay;  /* microseconds a shard */
  unsigned long putAt;  /* when it was taken */
  unsigned long at;     /* its next shard no earlier */
  unsigned long againAt; /* when it was taken again, while again */
  unsigned int stride;
  unsigned int km;
  unsigned int sent;    /* shards packed so far */
  unsigned char again;  /* taken again once a shard had left: its shards
                         * leave once more after its last */
};

struct egr {
  struct egrEnt *tab;
  unsigned char *pack;  /* [addrlen][addr][wire], 1 + 255 + dgramMax */
  unsigned char *seen;  /* a slot already in the pack */
  unsigned long lastSent;
  unsigned long lastPackD;  /* the delays packed into the last datagram Sent */
  unsigned long packAt;     /* the last Get of the datagram in hand */
  unsigned long packD;      /* and its packed delays */
  unsigned int maxShard;
  unsigned int turn;        /* the slot whose turn is next */
  unsigned int packLen;     /* the datagram in hand, 0 none */
  unsigned int packFrg;     /* and its fragments */
  unsigned char hasSent;
  unsigned char refused;    /* the last Put was refused for room */
};

int
rsecFrmEgrInit(
  struct rsecFrmEgr *x
){
  struct egr *e;
  unsigned int i;

  if (!x->realloc || !x->free || !x->tableSize || (!x->parity && x->lossPct >= 100)
   || (x->dtgHashSize && !x->dtgHashSign))
    return (0);
  if (!(e = x->realloc(0, sizeof (*e))))
    return (0);
  memset(e, 0, sizeof (*e));
  if (!(e->maxShard = rsecFrmShard(x->dgramMax, x->tagSize, x->dtgHashSize))
   || !(e->tab = x->realloc(0, x->tableSize * sizeof (*e->tab)))
   || !(e->pack = x->realloc(0, 1 + 255 + x->dgramMax))
   || !(e->seen = x->realloc(0, x->tableSize))) {
    x->free(e->seen);
    x->free(e->pack);
    x->free(e->tab);
    x->free(e);
    return (0);
  }
  for (i = 0; i < x->tableSize; ++i)
    e->tab[i].work = 0;
  x->opaque = e;
  return (1);
}

void
rsecFrmEgrFini(
  struct rsecFrmEgr *x
){
  struct egr *e;
  unsigned int i;

  if (!(e = x->opaque))
    return;
  for (i = 0; i < x->tableSize; ++i)
    x->free(e->tab[i].work);
  x->free(e->seen);
  x->free(e->pack);
  x->free(e->tab);
  x->free(e);
  x->opaque = 0;
}

int
rsecFrmEgrAgain(
  struct rsecFrmEgr *x
 ,const unsigned char *b
){
  struct egr *e;
  unsigned int prefix;
  unsigned int i;

  e = x->opaque;
  prefix = 1 + b[0] + x->tagSize;
  /* the address's length first, so an entry is compared within its own
   * bytes; a copy with a shard already gone, and not yet taken again,
   * is not this message: what has left may have reached its receiver,
   * which eats what follows as that train's, so the message is a new
   * copy, after it */
  for (i = 0; i < x->tableSize; ++i)
    if (e->tab[i].work && e->tab[i].work[0] == b[0] && !memcmp(e->tab[i].work, b, prefix)) {
      if (e->tab[i].sent && !e->tab[i].again)
        return (0);
      ++x->c.again;
      return (1);
    }
  return (0);
}

int
rsecFrmEgrPut(
  struct rsecFrmEgr *x
 ,const unsigned char *b
 ,unsigned int l
 ,unsigned long now
){
  const unsigned char *dp[256];
  unsigned char *pp[256];
  unsigned char vlq[2];
  struct egr *e;
  unsigned char *work;
  unsigned long delay;
  unsigned int prefix;
  unsigned int payLen;
  unsigned int slot;
  unsigned int k;
  unsigned int km;
  unsigned int sz;
  unsigned int pad;
  unsigned int vlqLen;
  unsigned int gap;
  unsigned int stride;
  unsigned int i;
  unsigned int m;

  e = x->opaque;
  /* as Get does: a shard due is held at now */
  for (i = 0; i < x->tableSize; ++i)
    if (e->tab[i].work && e->tab[i].sent < e->tab[i].km && !AFTER(e->tab[i].at, now))
      e->tab[i].at = now;
  if (l < 1)
    return (-1);
  prefix = 1 + b[0] + x->tagSize;
  if (l < prefix + 4)
    return (-1);
  delay = (unsigned long)b[prefix] << 24
        | (unsigned long)b[prefix + 1] << 16
        | (unsigned long)b[prefix + 2] << 8
        | b[prefix + 3];
  payLen = l - (prefix + 4);
  /* in bytes: the ceiling below can wrap within maxShard of UINT_MAX */
  if (payLen > 256 * e->maxShard)
    return (-1);
  /* the parity the rule gives the tag and k, or the declared loss k,
   * the two within 256 */
  k = payLen ? (payLen + e->maxShard - 1) / e->maxShard : 1;
  m = x->parity ? x->parity(x->parityCtx, b + 1 + b[0], k) : rsecFrmParity(k, x->lossPct);
  if (m > 256 - k)
    return (-1);
  km = k + m;
  /* the same address and tag still in the table, no shard of it gone:
   * that message, still to go */
  if (rsecFrmEgrAgain(x, b))
    return (2);
  /* or with a shard gone: the copy again, its shards once more after
   * its last, in its place in the table, so no two trains under the
   * tag interleave and the receiver meets a repeat (the tag's bytes are
   * one message's: the copy is the message) */
  for (slot = 0; slot < x->tableSize; ++slot)
    if (e->tab[slot].work && e->tab[slot].work[0] == b[0] && !memcmp(e->tab[slot].work, b, prefix)) {
      e->tab[slot].again = 1;
      e->tab[slot].againAt = now;
      e->refused = 0;
      ++x->c.anew;
      return (1);
    }
  for (slot = 0; slot < x->tableSize && e->tab[slot].work; ++slot);
  if (slot == x->tableSize) {
    if (!e->refused) {
      e->refused = 1;
      ++x->c.full;
    }
    return (0);
  }
  e->refused = 0;
  if (delay && km > QUARTER / delay)
    return (-1);
  /* the pace is elapsed time, read within the clock's range: an egress
   * idle past it reads a pace still running at most its length (the
   * header's clock) */
  if (e->hasSent && now - e->lastSent >= e->lastPackD)
    e->hasSent = 0;
  /* the message's own shard size, tighter than maxShard */
  sz = payLen ? (payLen + k - 1) / k : 0;
  pad = k * sz - payLen;
  if (sz < 128) {
    vlq[0] = sz;
    vlqLen = 1;
  } else {
    vlq[0] = 0x80 | ((sz - 1) >> 7);
    vlq[1] = (sz - 1) & 0x7f;
    vlqLen = 2;
  }
  gap = prefix + 4 + vlqLen;
  stride = gap + sz;
  if (!(work = x->realloc(0, (unsigned long)km * stride)))
    return (-1);
  memcpy(work, b, prefix);
  work[prefix] = k - 1;
  work[prefix + 1] = m;
  work[prefix + 2] = 0;
  work[prefix + 3] = pad;
  memcpy(work + prefix + 4, vlq, vlqLen);
  for (i = 0; i < km; ++i) {
    unsigned char *s;

    s = work + (unsigned long)i * stride;
    if (i)
      memcpy(s, work, gap);
    s[prefix + 2] = i;
    if (i < k) {
      unsigned int off;
      unsigned int len;

      off = i * sz;
      if ((len = payLen - off) > sz)
        len = sz;
      if (len)
        memcpy(s + gap, b + prefix + 4 + off, len);
      if (len < sz)
        memset(s + gap + len, 0, sz - len);
      dp[i] = s + gap;
    } else
      pp[i - k] = s + gap;
  }
  if (m && sz && rsecEncode(dp, pp, sz, k, m)) {
    x->free(work);
    return (-1);
  }
  e->tab[slot].work = work;
  e->tab[slot].delay = delay;
  e->tab[slot].stride = stride;
  e->tab[slot].km = km;
  e->tab[slot].sent = 0;
  e->tab[slot].putAt = now;
  e->tab[slot].at = now + delay;
  e->tab[slot].again = 0;
  return (1);
}

int
rsecFrmEgrDue(
  struct rsecFrmEgr *x
 ,unsigned long *due
){
  struct egr *e;
  unsigned long t;
  unsigned int i;
  int any;

  e = x->opaque;
  if (e->packLen) {
    *due = e->packAt;
    return (1);
  }
  /* the earliest a slot's next shard may leave */
  for (t = 0, any = 0, i = 0; i < x->tableSize; ++i)
    if (e->tab[i].work && e->tab[i].sent < e->tab[i].km) {
      if (!any || AFTER(t, e->tab[i].at))
        t = e->tab[i].at;
      any = 1;
    }
  if (!any)
    return (0);
  if (e->hasSent && AFTER(e->lastSent + e->lastPackD, t))
    t = e->lastSent + e->lastPackD;
  *due = t;
  return (1);
}

/*
 * The pack: the next shard of the first slot from the turn with one due
 * at now, then the next shard of every other slot due at now to the
 * same address, in turn from it, while there is room for the gate -- a
 * slot is a tag at an address, so no two fragments of a datagram share
 * a tag -- and the turn passes to the slot after the first.  The wait
 * after it is the SUM of the packed shards' delays: a delay is a slice
 * of wire time, and packing lets shards ride early, never for free.
 */
unsigned int
rsecFrmEgrGet(
  struct rsecFrmEgr *x
 ,unsigned long now
 ,const unsigned char **dgram
){
  struct egr *e;
  unsigned long due;
  unsigned int wp;
  unsigned int pos;
  unsigned int ei;
  unsigned int n;

  e = x->opaque;
  /* a shard due stays due at now however long it waits for its turn,
   * so no time here is further back than the last call */
  for (ei = 0; ei < x->tableSize; ++ei)
    if (e->tab[ei].work && e->tab[ei].sent < e->tab[ei].km && !AFTER(e->tab[ei].at, now))
      e->tab[ei].at = now;
  if (e->packLen) {
    e->packAt = now;
    goto held;
  }
  if (e->hasSent && now - e->lastSent >= e->lastPackD)
    e->hasSent = 0;
  if (!rsecFrmEgrDue(x, &due) || AFTER(due, now))
    return (0);
  /* a slot due at now: Due's earliest is one */
  for (ei = e->turn, n = 0; n < x->tableSize; ++n, ei = ei + 1 < x->tableSize ? ei + 1 : 0)
    if (e->tab[ei].work && e->tab[ei].sent < e->tab[ei].km
     && !AFTER(e->tab[ei].at, now))
      break;
  TESTASSERT(n < x->tableSize);
  e->turn = ei + 1 < x->tableSize ? ei + 1 : 0;
  wp = 1 + e->tab[ei].work[0];
  memcpy(e->pack, e->tab[ei].work, wp);
  memset(e->seen, 0, x->tableSize);
  memcpy(e->pack + wp, e->tab[ei].work + (unsigned long)e->tab[ei].sent * e->tab[ei].stride + wp, e->tab[ei].stride - wp);
  pos = e->tab[ei].stride;
  e->seen[ei] = 1;
  e->packD = e->tab[ei].delay;
  e->packFrg = 1;
  ++e->tab[ei].sent;
  e->tab[ei].at = now + e->tab[ei].delay;
  for (ei = e->turn, n = 1; n < x->tableSize; ++n, ei = ei + 1 < x->tableSize ? ei + 1 : 0) {
    unsigned int wj;
    unsigned int fl;

    if (!e->tab[ei].work || e->tab[ei].sent >= e->tab[ei].km
     || AFTER(e->tab[ei].at, now))
      continue;
    wj = 1 + e->tab[ei].work[0];
    fl = e->tab[ei].stride - wj;
    if (wj == wp
     && !memcmp(e->tab[ei].work, e->pack, wp)
     && pos + fl + x->dtgHashSize <= wp + x->dgramMax) {
      ++e->packFrg;
      memcpy(e->pack + pos, e->tab[ei].work + (unsigned long)e->tab[ei].sent * e->tab[ei].stride + wj, fl);
      pos += fl;
      e->seen[ei] = 1;
      if ((e->packD += e->tab[ei].delay) > QUARTER)
        e->packD = QUARTER;
      ++e->tab[ei].sent;
      e->tab[ei].at = now + e->tab[ei].delay;
    }
  }
  if (x->dtgHashSize)
    x->dtgHashSign(x->dtgHashCtx, e->pack, e->pack + pos, e->pack + wp, pos - wp);
  pos += x->dtgHashSize;
  e->packLen = pos;
  e->packAt = now;
held:
  *dgram = e->pack;
  return (e->packLen);
}

void
rsecFrmEgrSent(
  struct rsecFrmEgr *x
 ,unsigned long now
){
  struct egr *e;
  unsigned int i;

  e = x->opaque;
  if (!e->packLen)
    return;
  x->c.frg += e->packFrg;
  for (i = 0; i < x->tableSize; ++i)
    if (e->seen[i] && e->tab[i].work && e->tab[i].sent >= e->tab[i].km) {
      ++x->c.msg;
      if (now - e->tab[i].putAt > x->c.wait)
        x->c.wait = now - e->tab[i].putAt;
      /* taken again while it left: from its first shard, a delay on */
      if (e->tab[i].again) {
        e->tab[i].again = 0;
        e->tab[i].sent = 0;
        e->tab[i].putAt = e->tab[i].againAt;
        e->tab[i].at = now + e->tab[i].delay;
        continue;
      }
      x->free(e->tab[i].work);
      e->tab[i].work = 0;
    }
  e->lastSent = now;
  e->lastPackD = e->packD;
  e->hasSent = 1;
  e->packLen = 0;
}

/*
 * Ingress.  A reassembly: blob is the message being assembled, data
 * shards in place behind its [addrlen][addr][tag][lost] prefix, and 0
 * once it is delivered; the parity shards and the tag ride in mem.
 */
struct igrEnt {
  unsigned char *blob;
  unsigned char *parity;   /* m x shardSize, in mem */
  unsigned char *tag;      /* tagSize, in mem after the parity */
  unsigned int k;
  unsigned int m;
  unsigned int shardSize;
  unsigned int padding;
  unsigned int received;
  unsigned int age;
  unsigned int prefix;     /* 1 + addrlen + tagSize + 1 */
  unsigned char mark;      /* a train refused from its tag: no blob, no parity,
                            * the tag alone in mem, charged to no sender */
  unsigned char present[256];
  unsigned char mem[1];
};

struct igrDlv {
  unsigned char *b;
  unsigned int l;
};

struct igr {
  struct igrEnt **tab;     /* sorted by tag, used of them */
  struct igrDlv *dlv;      /* what the last Put left, two a fragment at most */
  unsigned int used;
  unsigned int maxShard;   /* a fragment's geometry is egress's for its length */
  unsigned int age;        /* fragments parsed, halved with every entry's */
  unsigned int held[256];  /* tagOwner: the entries by sender */
  unsigned int dlvCnt;
  unsigned int dlvNext;
};

int
rsecFrmIgrInit(
  struct rsecFrmIgr *x
){
  struct igr *g;
  unsigned int maxFrg;

  if (!x->realloc || !x->free || !x->tableSize || x->tagOwner > x->tagSize
   || (!x->parity && x->lossPct >= 100) || (x->dtgHashSize && !x->dtgHashVrfy))
    return (0);
  if (!(g = x->realloc(0, sizeof (*g))))
    return (0);
  memset(g, 0, sizeof (*g));
  /* a minimal fragment: [tag][k-1][m][si][pad][1-byte VLQ] */
  maxFrg = x->dgramMax / (x->tagSize + 5) + 1;
  if (!(g->maxShard = rsecFrmShard(x->dgramMax, x->tagSize, x->dtgHashSize))
   || !(g->tab = x->realloc(0, x->tableSize * sizeof (*g->tab)))
   || !(g->dlv = x->realloc(0, 2 * maxFrg * sizeof (*g->dlv)))) {
    x->free(g->dlv);
    x->free(g->tab);
    x->free(g);
    return (0);
  }
  x->opaque = g;
  return (1);
}

void
rsecFrmIgrFini(
  struct rsecFrmIgr *x
){
  struct igr *g;
  unsigned int i;

  if (!(g = x->opaque))
    return;
  for (i = g->dlvNext; i < g->dlvCnt; ++i)
    x->free(g->dlv[i].b);
  for (i = 0; i < g->used; ++i) {
    x->free(g->tab[i]->blob);
    x->free(g->tab[i]);
  }
  x->free(g->dlv);
  x->free(g->tab);
  x->free(g);
  x->opaque = 0;
}

int
rsecFrmIgrPut(
  struct rsecFrmIgr *x
 ,const unsigned char *adr
 ,const unsigned char *buf
 ,unsigned int n
){
  struct igr *g;
  struct igrEnt *ent;
  unsigned int tagSize;
  unsigned int wp;
  unsigned int pos;
  unsigned int slot;
  unsigned int i;
  unsigned int lru;
  unsigned int back;
  int full;

  g = x->opaque;
  if (g->dlvNext < g->dlvCnt)
    return (0);
  g->dlvCnt = g->dlvNext = 0;
  tagSize = x->tagSize;
  wp = 1 + adr[0];
  /* past the wire's size or short of one fragment: not of this wire */
  if (n > x->dgramMax
   || n < tagSize + 5 + x->dtgHashSize)
    return (1);

  /* the GATE, outermost, before any other work */
  if (x->dtgHashSize) {
    if (!x->dtgHashVrfy(x->dtgHashCtx, adr, buf + n - x->dtgHashSize, buf, n - x->dtgHashSize)) {
      ++x->c.hash;
      return (1);
    }
    n -= x->dtgHashSize;
  }

  for (pos = 0; pos + tagSize + 5 <= n;) {
    unsigned int k;
    unsigned int m;
    unsigned int si;
    unsigned int padding;
    unsigned int sz;
    unsigned int vlqLen;
    unsigned int hl;
    unsigned int fragEnd;
    unsigned int vo;
    unsigned int dataPresent;
    int found;

    /* the gate's key is the first fragment's sender: a fragment claiming
     * another is a holder of that key speaking for someone else */
    if (x->tagOwner && buf[pos + x->tagOwner - 1] != buf[x->tagOwner - 1]) {
      ++x->c.hash;
      break;
    }
    ++x->c.frg;
    k = buf[pos + tagSize] + 1;
    m = buf[pos + tagSize + 1];
    si = buf[pos + tagSize + 2];
    if (k + m > 256 || si >= k + m)
      goto unparsed;
    padding = buf[pos + tagSize + 3];
    vo = pos + tagSize + 4;
    if (buf[vo] & 0x80) {
      if (vo + 2 > n)
        goto unparsed;
      sz = (((buf[vo] & 0x7f) << 7) | (buf[vo + 1] & 0x7f)) + 1;
      vlqLen = 2;
    } else {
      sz = buf[vo];
      vlqLen = 1;
    }
    hl = tagSize + 4 + vlqLen;
    if ((fragEnd = pos + hl + sz) > n)
      goto unparsed;
    /* the geometry egress derives from a message's length and tag and
     * the declaration and nothing else: what a decode and an entry cost
     * is the message's, never a fragment's to choose.  Padding under k
     * makes the shard size the message's own, ceil(ml / k), and m is
     * the parity the rule gives the tag and k, or the loss k */
    {
      unsigned long ml;

      ml = (unsigned long)k * sz;
      if (padding >= k || padding > ml
       || m != (x->parity ? x->parity(x->parityCtx, buf + pos, k) : rsecFrmParity(k, x->lossPct))
       || ((ml -= padding) ? (ml + g->maxShard - 1) / g->maxShard : 1) != k
       || (x->msgMax && ml > x->msgMax)) {
        ++x->c.shape;
        pos = fragEnd;
        continue;
      }
    }
    /* halved with every entry's before it can wrap */
    if (++g->age >= ~0U / 2) {
      for (i = 0; i < g->used; ++i)
        g->tab[i]->age >>= 1;
      g->age >>= 1;
    }
    {
      unsigned int lo;
      unsigned int hi;

      lo = 0;
      hi = g->used;
      found = 0;
      while (lo < hi) {
        unsigned int mid;
        int c;

        mid = lo + (hi - lo) / 2;
        if ((c = memcmp(buf + pos, g->tab[mid]->tag, tagSize)) < 0)
          hi = mid;
        else if (c > 0)
          lo = mid + 1;
        else {
          found = 1;
          lo = mid;
          break;
        }
      }
      slot = lo;
    }

    /* a mismatch evicts: padding counts, since it sets the delivered
     * length, and two same-tag payloads fewer than k bytes apart agree
     * on k and shard size.  m is the tag's and k's, checked above, so
     * under one tag a k agreed is an m agreed */
    TESTASSERT(!found || g->tab[slot]->k != k || g->tab[slot]->m == m);
    if (found
     && (g->tab[slot]->k != k
      || g->tab[slot]->shardSize != sz || g->tab[slot]->padding != padding)) {
      i = slot;
      found = 0;
      full = 0;
      back = 0;
      goto evict;
    }
mismatched:

    /* a train delivered or refused whose k + m fragments have come, or
     * that holds this fragment's index already: the fragment can only
     * be a new send's, since a send carries each index once, so a new
     * train, asked again and delivered again.  At m = 0 a train of one
     * fragment leaves only a spent entry, or, refused, no mark, and so
     * every send of it was always asked and delivered */
    if (found && !g->tab[slot]->blob
     && (g->tab[slot]->received >= g->tab[slot]->k + g->tab[slot]->m || g->tab[slot]->present[si])) {
      if (g->tab[slot]->received < g->tab[slot]->k + g->tab[slot]->m)
        ++x->c.repeat;
      if (x->tagOwner && !g->tab[slot]->mark)
        --g->held[g->tab[slot]->tag[x->tagOwner - 1]];
      x->free(g->tab[slot]);
      if (slot < --g->used)
        memmove(g->tab + slot, g->tab + slot + 1, (g->used - slot) * sizeof (*g->tab));
      found = 0;
    }

    /* a train refused: the rest of it is refused unasked, whatever the
     * caller would say now */
    if (found && g->tab[slot]->mark) {
      ent = g->tab[slot];
      ++x->c.refused;
      ent->present[si] = 1;
      ++ent->received;
      ent->age = g->age;
      pos = fragEnd;
      continue;
    }

    /* no train under this tag: the caller may know already that its
     * message would move nothing, ahead of an entry, which could evict
     * one in flight, and a decode.  It is asked once a train: a train
     * begun is carried to its end, one delivered eats its stragglers,
     * and one refused is marked, so its other fragments are refused
     * unasked in whatever order they come, until a repeat ends it
     * (above).  A mark takes the room of an entry whose train's
     * fragments have all come, which holds nothing, else of the mark
     * least recently fed, whose train is then unmarked, and is charged
     * to no sender: the refusal gives up no train that can still use
     * its entry.  With no such room it is not kept, and the
     * train's next fragment is asked again, a new train if taken */
    if (!found && x->tagOk && !x->tagOk(x->tagOkCtx, buf + pos, si)) {
      ++x->c.refused;
      ++x->c.refusedMsg;
      if (k + m < 2) {
        pos = fragEnd;
        continue;
      }
      if (g->used < x->tableSize)
        goto mark;
      for (lru = g->used, i = 0; i < g->used; ++i)
        if (!g->tab[i]->blob && g->tab[i]->received >= g->tab[i]->k + g->tab[i]->m
         && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
          lru = i;
      if (lru == g->used)
        for (i = 0; i < g->used; ++i)
          if (g->tab[i]->mark && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
            lru = i;
      if (lru == g->used) {
        ++x->c.unmarked;
        pos = fragEnd;
        continue;
      }
      if ((i = lru) < slot)
        --slot;
      full = 0;
      back = 2;
      goto evict;
    }

    /* a new tag on a full table evicts an entry whose train's fragments
     * have all come first, which holds nothing, then a mark, which costs
     * a refusal's memory, unmarked, then the least recently fed, of the
     * sender holding the most where the tag names its sender: one
     * delivered first, which costs nothing, then one in flight, a loss */
    if (!found && g->used >= x->tableSize) {
      unsigned int own;

      for (lru = g->used, i = 0; i < g->used; ++i)
        if (!g->tab[i]->blob && g->tab[i]->received >= g->tab[i]->k + g->tab[i]->m
         && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
          lru = i;
      if (lru == g->used)
        for (i = 0; i < g->used; ++i)
          if (g->tab[i]->mark && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
            lru = i;
      if (lru == g->used) {
        own = 0;
        if (x->tagOwner) {
          own = buf[pos + x->tagOwner - 1];
          for (i = 0; i < 256; ++i)
            if (g->held[i] > g->held[own])
              own = i;
        }
        for (i = 0; i < g->used; ++i)
          if ((!x->tagOwner || g->tab[i]->tag[x->tagOwner - 1] == own) && !g->tab[i]->blob
           && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
            lru = i;
        if (lru == g->used)
          for (i = 0; i < g->used; ++i)
            if ((!x->tagOwner || g->tab[i]->tag[x->tagOwner - 1] == own)
             && (lru == g->used || g->tab[i]->age < g->tab[lru]->age))
              lru = i;
      }
      if ((i = lru) < slot)
        --slot;
      full = 1;
      back = 1;
      goto evict;
    }
evicted:

    if (!found) {
      if (!(ent = x->realloc(0, sizeof (*ent) + (unsigned long)m * sz + tagSize)))
        break;
      ent->parity = ent->mem;
      ent->tag = ent->mem + (unsigned long)m * sz;
      ent->k = k;
      ent->m = m;
      ent->shardSize = sz;
      ent->padding = padding;
      ent->mark = 0;
      ent->received = 0;
      ent->age = g->age;
      ent->prefix = wp + tagSize + 1;
      memcpy(ent->tag, buf + pos, tagSize);
      memset(ent->present, 0, sizeof (ent->present));
      if (!(ent->blob = x->realloc(0, ent->prefix + (unsigned long)k * sz))) {
        x->free(ent);
        break;
      }
      memcpy(ent->blob, adr, wp);
      memcpy(ent->blob + wp, buf + pos, tagSize);
      ent->blob[wp + tagSize] = 0;
      if (slot < g->used)
        memmove(g->tab + slot + 1, g->tab + slot, (g->used - slot) * sizeof (*g->tab));
      g->tab[slot] = ent;
      ++g->used;
      if (x->tagOwner)
        ++g->held[ent->tag[x->tagOwner - 1]];
    }
    ent = g->tab[slot];

    /* delivered: a straggler at an index the train has not seen,
     * counted against it (a repeat ended it above) */
    if (!ent->blob) {
      ++x->c.late;
      ent->present[si] = 1;
      ++ent->received;
      pos = fragEnd;
      continue;
    }
    if (ent->present[si]) {
      ++x->c.dup;
      pos = fragEnd;
      continue;
    }
    if (si < k)
      memcpy(ent->blob + ent->prefix + (unsigned long)si * sz, buf + pos + hl, sz);
    else
      memcpy(ent->parity + (unsigned long)(si - k) * sz, buf + pos + hl, sz);
    ent->present[si] = 1;
    ++ent->received;
    ent->age = g->age;
    pos = fragEnd;
    if (ent->received < k)
      continue;

    for (dataPresent = 0, i = 0; i < k; ++i)
      if (ent->present[i])
        ++dataPresent;
    if (dataPresent < k) {
      const unsigned char *rp[256];
      unsigned char *op[256];
      unsigned char idx[256];
      unsigned char *ws;
      unsigned int ri;

      if (!(ws = x->realloc(0, RS_WORK_SIZE(k))))
        goto drop;
      /* the data shards present are their own output, in the blob */
      for (ri = 0, i = 0; i < k; ++i)
        if (ent->present[i]) {
          rp[ri] = ent->blob + ent->prefix + (unsigned long)i * sz;
          idx[ri++] = i;
        }
      for (i = k; i < k + ent->m && ri < k; ++i)
        if (ent->present[i]) {
          rp[ri] = ent->parity + (unsigned long)(i - k) * sz;
          idx[ri++] = i;
        }
      for (i = 0; i < k; ++i)
        op[i] = ent->blob + ent->prefix + (unsigned long)i * sz;
      if (rsecDecode(rp, idx, op, sz, k, ent->m, ws)) {
        x->free(ws);
        goto drop;
      }
      x->free(ws);
      ++x->c.dcd;
    }
    g->dlv[g->dlvCnt].b = ent->blob;
    g->dlv[g->dlvCnt++].l = ent->prefix + k * sz - ent->padding;
    ++x->c.msg;
    ent->blob = 0;
    continue;

    /* the decode refused, this context's memory: a loss, as an eviction
     * is, noticed and counted */
drop:
    i = slot;
    full = 0;
    back = 3;
    goto evict;

    /* a gate-passed fragment that does not parse ends its datagram,
     * counted */
unparsed:
    ++x->c.shape;
    break;

    /* a refused train's mark at slot, its first fragment's index held */
mark:
    if (!(ent = x->realloc(0, sizeof (*ent) + tagSize))) {
      ++x->c.unmarked;
      pos = fragEnd;
      continue;
    }
    ent->blob = 0;
    ent->parity = 0;
    ent->tag = ent->mem;
    ent->k = k;
    ent->m = m;
    ent->shardSize = sz;
    ent->padding = padding;
    ent->mark = 1;
    ent->received = 1;
    ent->age = g->age;
    ent->prefix = 0;
    memcpy(ent->tag, buf + pos, tagSize);
    memset(ent->present, 0, sizeof (ent->present));
    ent->present[si] = 1;
    if (slot < g->used)
      memmove(g->tab + slot + 1, g->tab + slot, (g->used - slot) * sizeof (*g->tab));
    g->tab[slot] = ent;
    ++g->used;
    pos = fragEnd;
    continue;

    /* the entry at i evicted, a loss when not yet delivered, unmarked
     * when a mark with fragments to come; slot is the new entry's place
     * once it is gone.  back: 0 the mismatch's, 1 a new tag's, 2 a mark's,
     * 3 the refused decode's, whose fragment is spent */
evict:
    ent = g->tab[i];
    if (ent->blob) {
      ++x->c.evict;
      if (full)
        ++x->c.evictFull;
      ent->blob[ent->prefix - 1] = ent->received;
      g->dlv[g->dlvCnt].b = ent->blob;
      g->dlv[g->dlvCnt++].l = ent->prefix;
    }
    if (ent->mark && ent->received < ent->k + ent->m)
      ++x->c.unmarked;
    if (x->tagOwner && !ent->mark)
      --g->held[ent->tag[x->tagOwner - 1]];
    x->free(ent);
    if (i < --g->used)
      memmove(g->tab + i, g->tab + i + 1, (g->used - i) * sizeof (*g->tab));
    if (!back)
      goto mismatched;
    if (back == 2)
      goto mark;
    if (back == 3)
      continue;
    goto evicted;
  }
  return (1);
}

unsigned char *
rsecFrmIgrGet(
  struct rsecFrmIgr *x
 ,unsigned int *l
){
  struct igr *g;

  g = x->opaque;
  if (g->dlvNext >= g->dlvCnt)
    return (0);
  *l = g->dlv[g->dlvNext].l;
  return (g->dlv[g->dlvNext++].b);
}
