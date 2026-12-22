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
 * Both tables are found by a tree, an AVL tree (Adelson-Velsky and
 * Landis), balanced and iterative, after memDta's avl: what a find, an
 * entry in and an entry out cost is logarithmic in what is held
 * whatever the keys.  A node is the first member of the entry it orders,
 * so a tree allocates nothing.
 */
struct node {
  struct node *kid[2];     /* the lesser keys and the greater */
  struct node *up;
  signed char bal;         /* the greater side's height less the lesser's */
};

/* p's kid on side s takes its place, p its kid on the other */
static void
nodeTurn(
  struct node **root
 ,struct node *p
 ,int s
){
  struct node *n;

  n = p->kid[s];
  if ((p->kid[s] = n->kid[!s]))
    p->kid[s]->up = p;
  n->kid[!s] = p;
  if (!(n->up = p->up))
    *root = n;
  else
    n->up->kid[n->up->kid[1] == p] = n;
  p->up = n;
}

/* p two taller on side s: balanced, the subtree's root p's up after;
 * 1 where its height fell by one, 0 where it is unchanged */
static int
nodeLean(
  struct node **root
 ,struct node *p
 ,int s
){
  struct node *n;
  struct node *y;
  int w;

  n = p->kid[s];
  w = s ? 1 : -1;
  if (n->bal == -w) {
    y = n->kid[!s];
    nodeTurn(root, n, !s);
    nodeTurn(root, p, s);
    p->bal = y->bal == w ? -w : 0;
    n->bal = y->bal == -w ? w : 0;
    y->bal = 0;
    return (1);
  }
  nodeTurn(root, p, s);
  if (!n->bal) {
    p->bal = w;
    n->bal = -w;
    return (0);
  }
  p->bal = n->bal = 0;
  return (1);
}

/* n in, at side s of up, where a find of its key ended */
static void
nodeIn(
  struct node **root
 ,struct node *n
 ,struct node *up
 ,int s
){
  int w;

  n->kid[0] = n->kid[1] = 0;
  n->bal = 0;
  if (!(n->up = up)) {
    *root = n;
    return;
  }
  up->kid[s] = n;
  for (; up; n = up, up = n->up) {
    s = up->kid[1] == n;
    w = s ? 1 : -1;
    if (up->bal == w) {
      nodeLean(root, up, s);
      return;
    }
    if ((up->bal += w) == 0)
      return;                           /* the height is unchanged */
  }
}

/* n out: with two kids, the next key, which has no lesser kid, is
 * relinked into its place */
static void
nodeOut(
  struct node **root
 ,struct node *n
){
  struct node *p;                       /* the node a side of which shortened */
  struct node *q;
  int s;                                /* that side */
  int w;

  if (n->kid[0] && n->kid[1]) {
    for (q = n->kid[1]; q->kid[0]; q = q->kid[0])
      ;
    if (q->up == n) {
      p = q;
      s = 1;
    } else {
      p = q->up;
      s = 0;
      if ((p->kid[0] = q->kid[1]))
        p->kid[0]->up = p;
      q->kid[1] = n->kid[1];
      q->kid[1]->up = q;
    }
    q->kid[0] = n->kid[0];
    q->kid[0]->up = q;
    q->bal = n->bal;
    if (!(q->up = n->up))
      *root = q;
    else
      q->up->kid[q->up->kid[1] == n] = q;
  } else {
    q = n->kid[0] ? n->kid[0] : n->kid[1];
    p = n->up;
    if (q)
      q->up = p;
    s = 0;
    if (!p)
      *root = q;
    else
      p->kid[s = p->kid[1] == n] = q;
  }
  while (p) {
    w = s ? 1 : -1;
    if (!p->bal) {
      p->bal = -w;
      return;                           /* the height is unchanged */
    }
    if (p->bal == w)
      p->bal = 0;
    else {
      if (!nodeLean(root, p, !s))
        return;
      p = p->up;
    }
    n = p;
    if ((p = n->up))
      s = p->kid[1] == n;
  }
}

/* a set of places, a bit each, 32 a word */
#define WORDS(n)   (((n) + 31) / 32)
#define IN(w, i)   ((w)[(i) / 32] |= 1U << (i) % 32)
#define OUT(w, i)  ((w)[(i) / 32] &= ~(1U << (i) % 32))

/* the first place in the set w at i or after, or n, how many places
 * there are, where none is */
static unsigned int
bitFrom(
  const unsigned int *w
 ,unsigned int i
 ,unsigned int n
){
  unsigned int v;

  if (i >= n)
    return (n);
  v = w[i / 32] >> i % 32;
  if (!v)
    for (i = i / 32 * 32 + 32; i < n && !(v = w[i / 32]); i += 32)
      ;
  if (!v)
    return (n);
  for (; !(v & 0xff); v >>= 8)
    i += 8;
  for (; !(v & 1); v >>= 1)
    ++i;
  return (i);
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
 * No call scans the table for a slot.  A message is found by its [addrlen]
 * [addr][tag] in the tree.  A slot with a shard to go waits in a heap by
 * its at, the earliest first, and once a Get or a Put finds that at past
 * it is due: a bit in the set of all that are and in the set of those to
 * its address, until a Get packs its shard.  So a datagram is packed from
 * the slots due to one address, and the free slots, the due and the
 * packed are sets read a word at a time, from the turn or the lowest.
 */
struct egrEnt {
  struct node node;     /* ordered by the work's [addrlen][addr][tag] */
  unsigned char *work;  /* 0: a free slot */
  unsigned long delay;  /* microseconds a shard */
  unsigned long putAt;  /* when it was taken */
  unsigned long againAt; /* when it was taken again, while again */
  unsigned int stride;
  unsigned int km;
  unsigned int sent;    /* shards packed so far */
  unsigned int adr;     /* its address's set */
  unsigned char again;  /* taken again once a shard had left: its shards
                         * leave once more after its last */
};

/* the most places an egress takes: its due sets by address are a set
 * of every place for each place, 2 MB here */
#define EGR_MAX 4096

struct egrAt {
  unsigned long at;     /* a slot's next shard no earlier */
  unsigned int slot;
};

struct egr {
  struct egrEnt *tab;
  struct node *root;
  struct egrAt *later;  /* the heap, nLater of them, behind tab in its block */
  unsigned int *room;   /* a set: the free slots, */
  unsigned int *due;    /* those with a shard due, */
  unsigned int *seen;   /* those in the pack, */
  unsigned int *adrDue; /* and by address, those due to it */
  unsigned int *adrCnt; /* by address, its slots taken */
  unsigned int *adrFree; /* the addresses' sets no slot has, nFree */
  unsigned char *pack;  /* [addrlen][addr][wire], 1 + 255 + dgramMax */
  unsigned long heldAt; /* the last Get's or Put's now, every due slot's at */
  unsigned long lastSent;
  unsigned long lastPackD;  /* the delays packed into the last datagram Sent */
  unsigned long packAt;     /* the last Get of the datagram in hand */
  unsigned long packD;      /* and its packed delays */
  unsigned int maxShard;
  unsigned int turn;        /* the slot whose turn is next */
  unsigned int packLen;     /* the datagram in hand, 0 none */
  unsigned int packFrg;     /* and its fragments */
  unsigned int nLater;
  unsigned int nDue;
  unsigned int nFree;
  unsigned char hasSent;
  unsigned char refused;    /* the last Put was refused for room */
};

/* the slot of b's [addrlen][addr][tag], or 0: then where it would go, its
 * up and side, and the slots before and after it in the tree's order */
static struct egrEnt *
egrFind(
  const struct rsecFrmEgr *x
 ,const unsigned char *b
 ,struct node **up
 ,struct node **near
 ,int *side
){
  const struct egr *e;
  struct node *n;
  unsigned int prefix;
  int c;

  e = x->opaque;
  prefix = 1 + b[0] + x->tagSize;
  near[0] = near[1] = *up = 0;
  *side = 0;
  for (n = e->root; n; n = n->kid[*side]) {
    /* the address's length first, so a key is compared within its own
     * bytes */
    if (!(c = b[0] - ((const struct egrEnt *)n)->work[0])
     && !(c = memcmp(b, ((const struct egrEnt *)n)->work, prefix)))
      return ((struct egrEnt *)n);
    *up = n;
    *side = c > 0;
    near[c < 0] = n;
  }
  return (0);
}

/* a slot's next shard, at: into the heap */
static void
egrLater(
  struct egr *e
 ,unsigned long at
 ,unsigned int slot
){
  unsigned int i;

  for (i = e->nLater++; i && AFTER(e->later[(i - 1) / 2].at, at); i = (i - 1) / 2)
    e->later[i] = e->later[(i - 1) / 2];
  e->later[i].at = at;
  e->later[i].slot = slot;
}

/* the slots whose at has come: due, and held at now */
static void
egrHold(
  const struct rsecFrmEgr *x
 ,unsigned long now
){
  struct egr *e;
  struct egrAt l;
  unsigned int i;
  unsigned int j;

  e = x->opaque;
  e->heldAt = now;
  while (e->nLater && !AFTER(e->later[0].at, now)) {
    i = e->later[0].slot;
    IN(e->due, i);
    IN(e->adrDue + e->tab[i].adr * WORDS(x->tableSize), i);
    ++e->nDue;
    l = e->later[--e->nLater];
    for (i = 0; (j = 2 * i + 1) < e->nLater; i = j) {
      if (j + 1 < e->nLater && AFTER(e->later[j].at, e->later[j + 1].at))
        ++j;
      if (!AFTER(l.at, e->later[j].at))
        break;
      e->later[i] = e->later[j];
    }
    e->later[i] = l;
  }
}

int
rsecFrmEgrInit(
  struct rsecFrmEgr *x
){
  struct egr *e;
  unsigned long w;
  unsigned int i;

  if (!x->realloc || !x->free || !x->tableSize || x->tableSize > EGR_MAX
   || (!x->parity && x->lossPct >= 100) || (x->dtgHashSize && !x->dtgHashSign))
    return (0);
  if (!(e = x->realloc(0, sizeof (*e))))
    return (0);
  memset(e, 0, sizeof (*e));
  if (!(e->maxShard = rsecFrmShard(x->dgramMax, x->tagSize, x->dtgHashSize))
   || !(e->tab = x->realloc(0, x->tableSize * (sizeof (*e->tab) + sizeof (*e->later))))
   || !(e->pack = x->realloc(0, 1 + 255 + x->dgramMax))
   || !(e->room = x->realloc(0, ((3UL + x->tableSize) * WORDS(x->tableSize) + 2UL * x->tableSize) * sizeof (*e->room)))) {
    x->free(e->pack);
    x->free(e->tab);
    x->free(e);
    return (0);
  }
  e->later = (struct egrAt *)(e->tab + x->tableSize);
  w = WORDS(x->tableSize);
  e->due = e->room + w;
  e->seen = e->due + w;
  e->adrDue = e->seen + w;
  e->adrCnt = e->adrDue + x->tableSize * w;
  e->adrFree = e->adrCnt + x->tableSize;
  memset(e->room, 0, ((3 + x->tableSize) * w + x->tableSize) * sizeof (*e->room));
  for (i = 0; i < x->tableSize; ++i) {
    e->tab[i].work = 0;
    IN(e->room, i);
    e->adrFree[i] = i;
  }
  e->nFree = x->tableSize;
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
  x->free(e->room);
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
  struct egrEnt *s;
  struct node *up;
  struct node *near[2];
  int side;

  /* a copy with a shard already gone, and not yet taken again, is not
   * this message: what has left may have reached its receiver, which eats
   * what follows as that train's, so the message is a new copy, after it */
  if (!(s = egrFind(x, b, &up, near, &side)) || (s->sent && !s->again))
    return (0);
  ++x->c.again;
  return (1);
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
  struct egrEnt *s;
  struct node *up;
  struct node *near[2];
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
  int side;

  e = x->opaque;
  /* as Get does: a shard due is held at now */
  egrHold(x, now);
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
   * that message, still to go; or with a shard gone: the copy again, its
   * shards once more after its last, in its place in the table, so no two
   * trains under the tag interleave and the receiver meets a repeat (the
   * tag's bytes are one message's: the copy is the message) */
  if ((s = egrFind(x, b, &up, near, &side))) {
    if (!s->sent || s->again) {
      ++x->c.again;
      return (2);
    }
    s->again = 1;
    s->againAt = now;
    e->refused = 0;
    ++x->c.anew;
    return (1);
  }
  slot = bitFrom(e->room, 0, x->tableSize);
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
    unsigned char *f;

    f = work + (unsigned long)i * stride;
    if (i)
      memcpy(f, work, gap);
    f[prefix + 2] = i;
    if (i < k) {
      unsigned int off;
      unsigned int len;

      off = i * sz;
      if ((len = payLen - off) > sz)
        len = sz;
      if (len)
        memcpy(f + gap, b + prefix + 4 + off, len);
      if (len < sz)
        memset(f + gap + len, 0, sz - len);
      dp[i] = f + gap;
    } else
      pp[i - k] = f + gap;
  }
  if (m && sz && rsecEncode(dp, pp, sz, k, m)) {
    x->free(work);
    return (-1);
  }
  s = e->tab + slot;
  OUT(e->room, slot);
  /* the slots to one address lie together in the tree's order, so where
   * there is one it is beside this */
  for (i = 0; i < 2; ++i)
    if (near[i] && ((struct egrEnt *)near[i])->work[0] == b[0]
     && !memcmp(((struct egrEnt *)near[i])->work, b, 1 + b[0]))
      break;
  s->adr = i < 2 ? ((struct egrEnt *)near[i])->adr : e->adrFree[--e->nFree];
  ++e->adrCnt[s->adr];
  s->work = work;
  nodeIn(&e->root, &s->node, up, side);
  s->delay = delay;
  s->stride = stride;
  s->km = km;
  s->sent = 0;
  s->putAt = now;
  s->again = 0;
  egrLater(e, now + delay, slot);
  return (1);
}

int
rsecFrmEgrHas(
  const struct rsecFrmEgr *x
 ,const unsigned char *b
){
  struct node *up;
  struct node *near[2];
  int side;

  return (egrFind(x, b, &up, near, &side) != 0);
}

int
rsecFrmEgrDue(
  struct rsecFrmEgr *x
 ,unsigned long *due
){
  struct egr *e;
  unsigned long t;

  e = x->opaque;
  if (e->packLen) {
    *due = e->packAt;
    return (1);
  }
  /* the earliest a slot's next shard may leave */
  if (e->nDue)
    t = e->heldAt;
  else if (e->nLater)
    t = e->later[0].at;
  else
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
  struct egrEnt *s;
  unsigned int *mine;
  unsigned long due;
  unsigned int wp;
  unsigned int pos;
  unsigned int first;
  unsigned int ei;
  unsigned int fl;
  int round;

  e = x->opaque;
  /* a shard due stays due at now however long it waits for its turn,
   * so no time here is further back than the last call */
  egrHold(x, now);
  if (e->packLen) {
    e->packAt = now;
    goto held;
  }
  if (e->hasSent && now - e->lastSent >= e->lastPackD)
    e->hasSent = 0;
  if (!rsecFrmEgrDue(x, &due) || AFTER(due, now))
    return (0);
  /* a slot due at now: Due's earliest is one */
  if ((ei = bitFrom(e->due, e->turn, x->tableSize)) == x->tableSize)
    ei = bitFrom(e->due, 0, x->tableSize);
  TESTASSERT(ei < x->tableSize);
  first = ei;
  s = e->tab + ei;
  mine = e->adrDue + s->adr * WORDS(x->tableSize);
  wp = 1 + s->work[0];
  pos = wp;
  memcpy(e->pack, s->work, wp);
  memset(e->seen, 0, WORDS(x->tableSize) * sizeof (*e->seen));
  e->packD = 0;
  e->packFrg = 0;
  e->turn = ei + 1 < x->tableSize ? ei + 1 : 0;
  /* the first's shard, then, once round from it, those that fit of
   * the others due to its address, while the least fragment would: a tag,
   * its four bytes and a length of one */
  for (round = 0;;) {
    fl = s->stride - wp;
    if (!e->packFrg || pos + fl + x->dtgHashSize <= wp + x->dgramMax) {
      ++e->packFrg;
      memcpy(e->pack + pos, s->work + (unsigned long)s->sent * s->stride + wp, fl);
      pos += fl;
      IN(e->seen, ei);
      OUT(e->due, ei);
      OUT(mine, ei);
      --e->nDue;
      if ((e->packD += s->delay) > QUARTER)
        e->packD = QUARTER;
      if (++s->sent < s->km)
        egrLater(e, now + s->delay, ei);
    }
    if (pos + x->tagSize + 5 + x->dtgHashSize > wp + x->dgramMax)
      break;
    if ((ei = bitFrom(mine, ei + 1, x->tableSize)) == x->tableSize && !round) {
      round = 1;
      ei = bitFrom(mine, 0, x->tableSize);
    }
    if (ei == x->tableSize || (round && ei > first))
      break;
    s = e->tab + ei;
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
  for (i = 0; (i = bitFrom(e->seen, i, x->tableSize)) < x->tableSize; ++i)
    if (e->tab[i].sent >= e->tab[i].km) {
      ++x->c.msg;
      if (now - e->tab[i].putAt > x->c.wait)
        x->c.wait = now - e->tab[i].putAt;
      if (x->left)
        x->left(x->leftCtx, e->tab[i].work, now);
      /* taken again while it left: from its first shard, a delay on */
      if (e->tab[i].again) {
        e->tab[i].again = 0;
        e->tab[i].sent = 0;
        e->tab[i].putAt = e->tab[i].againAt;
        egrLater(e, now + e->tab[i].delay, i);
        continue;
      }
      nodeOut(&e->root, &e->tab[i].node);
      x->free(e->tab[i].work);
      e->tab[i].work = 0;
      IN(e->room, i);
      if (!--e->adrCnt[e->tab[i].adr])
        e->adrFree[e->nFree++] = e->tab[i].adr;
    }
  e->lastSent = now;
  e->lastPackD = e->packD;
  e->hasSent = 1;
  e->packLen = 0;
}

/*
 * Ingress.  A reassembly: blob is the message being assembled, data
 * shards in place behind its [addrlen][addr][tag][lost] prefix, and 0
 * once it is delivered; the parity shards and the tag ride in mem.  It
 * stands in one line, the trains in flight or those delivered short a
 * fragment, each by its sender where the tag names it, or the refused,
 * each line in the order its trains were last fed, so a full table
 * finds the one it evicts at a line's head.
 */
struct igrEnt {
  struct node node;        /* ordered by the tag */
  struct igrLine *line;
  struct igrEnt *prev;     /* fed before it, */
  struct igrEnt *next;     /* and after */
  unsigned char *blob;
  unsigned char *parity;   /* m x shardSize, in mem */
  unsigned char *tag;      /* tagSize, in mem after the parity */
  unsigned int k;
  unsigned int m;
  unsigned int shardSize;
  unsigned int padding;
  unsigned int received;
  unsigned int prefix;     /* 1 + addrlen + tagSize + 1 */
  unsigned char mark;      /* a train refused from its tag: no blob, no parity,
                            * the tag alone in mem, charged to no sender */
  unsigned char present[256];
  unsigned char mem[1];
};

struct igrLine {
  struct igrEnt *head;     /* the least recently fed */
  struct igrEnt *tail;
};

/* out of its line, and to the tail of one */
#define LINE_OUT(e) do { \
    if ((e)->prev) \
      (e)->prev->next = (e)->next; \
    else \
      (e)->line->head = (e)->next; \
    if ((e)->next) \
      (e)->next->prev = (e)->prev; \
    else \
      (e)->line->tail = (e)->prev; \
  } while (0)
#define LINE_IN(e, l) do { \
    (e)->line = (l); \
    (e)->next = 0; \
    if (((e)->prev = (e)->line->tail)) \
      (e)->prev->next = (e); \
    else \
      (e)->line->head = (e); \
    (e)->line->tail = (e); \
  } while (0)
/* the sender's lines of a train under tag, or the one there is */
#define OWNER(x, tag) ((x)->tagOwner ? (tag)[(x)->tagOwner - 1] : 0)

struct igrDlv {
  unsigned char *b;
  unsigned int l;
};

struct igr {
  struct node *root;       /* the entries, used of them */
  struct igrDlv *dlv;      /* what the last Put left, two a fragment at most */
  unsigned int used;
  unsigned int maxShard;   /* a fragment's geometry is egress's for its length */
  unsigned int held[256];  /* the entries by sender, the refused aside */
  unsigned int dlvCnt;
  unsigned int dlvNext;
  struct igrLine flight[256];  /* by sender, the trains in flight, */
  struct igrLine done[256];    /* those delivered, a fragment still to come, */
  struct igrLine refused;      /* and those refused, any sender's */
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
   || !(g->dlv = x->realloc(0, 2 * maxFrg * sizeof (*g->dlv)))) {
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
  struct igrEnt *ent;
  struct igrEnt *next;
  unsigned int i;

  if (!(g = x->opaque))
    return;
  for (i = g->dlvNext; i < g->dlvCnt; ++i)
    x->free(g->dlv[i].b);
  for (i = 0; i < 2 * 256 + 1; ++i)
    for (ent = i < 256 ? g->flight[i].head : i < 2 * 256 ? g->done[i - 256].head : g->refused.head; ent; ent = next) {
      next = ent->next;
      x->free(ent->blob);
      x->free(ent);
    }
  x->free(g->dlv);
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
  struct igrEnt *hit;      /* the entry under the fragment's tag, or 0 */
  struct node *up;         /* where a new entry under it would go, */
  unsigned int tagSize;
  unsigned int wp;
  unsigned int pos;
  unsigned int i;
  unsigned int back;
  int side;                /* on this side of up */
  int moved;               /* an entry went since the find: find it again */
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
    moved = 0;
seek:
    {
      struct node *nd;
      int c;

      for (hit = 0, up = 0, side = 0, nd = g->root; nd; nd = nd->kid[side]) {
        if (!(c = memcmp(buf + pos, ((struct igrEnt *)nd)->tag, tagSize))) {
          hit = (struct igrEnt *)nd;
          break;
        }
        up = nd;
        side = c > 0;
      }
    }
    if (moved)
      goto sought;

    /* a mismatch evicts: padding counts, since it sets the delivered
     * length, and two same-tag payloads fewer than k bytes apart agree
     * on k and shard size.  m is the tag's and k's, checked above, so
     * under one tag a k agreed is an m agreed */
    TESTASSERT(!hit || hit->k != k || hit->m == m);
    if (hit && (hit->k != k || hit->shardSize != sz || hit->padding != padding)) {
      ent = hit;
      hit = 0;
      full = 0;
      back = 0;
      goto evict;
    }
mismatched:

    /* a train delivered or refused that holds this fragment's index
     * already: the fragment can only be a new send's, since a send
     * carries each index once, so a new train, asked again and delivered
     * again.  One whose k + m fragments have all come left no entry, so
     * every send after it is asked and delivered, as is every send of a
     * train of one fragment */
    TESTASSERT(!hit || hit->received < hit->k + hit->m);
    if (hit && !hit->blob && hit->present[si]) {
      ++x->c.repeat;
      if (!hit->mark)
        --g->held[OWNER(x, hit->tag)];
      LINE_OUT(hit);
      nodeOut(&g->root, &hit->node);
      --g->used;
      moved = 1;
      x->free(hit);
      hit = 0;
    }

    /* a train refused: the rest of it is refused unasked, whatever the
     * caller would say now */
    if (hit && hit->mark) {
      ent = hit;
      ++x->c.refused;
      ent->present[si] = 1;
      ++ent->received;
      LINE_OUT(ent);
      LINE_IN(ent, &g->refused);
      pos = fragEnd;
      if (ent->received < ent->k + ent->m)
        continue;
      goto whole;
    }

    /* no train under this tag: the caller may know already that its
     * message would move nothing, ahead of an entry, which could evict
     * one in flight, and a decode.  It is asked once a train: a train
     * begun is carried to its end, one delivered eats its stragglers,
     * and one refused is marked, so its other fragments are refused
     * unasked in whatever order they come, until the last of them or a
     * repeat ends it (above).  On a full table a mark takes the room of
     * the mark least recently fed, whose train is then unmarked, and is
     * charged to no sender: the refusal gives up no train that can still
     * use its entry.  With no such room it is not kept, and the
     * train's next fragment is asked again, a new train if taken */
    if (!hit && x->tagOk && !x->tagOk(x->tagOkCtx, buf + pos, si)) {
      ++x->c.refused;
      ++x->c.refusedMsg;
      if (k + m < 2) {
        pos = fragEnd;
        continue;
      }
      if (g->used < x->tableSize)
        goto mark;
      if (!(ent = g->refused.head)) {
        ++x->c.unmarked;
        pos = fragEnd;
        continue;
      }
      full = 0;
      back = 2;
      goto evict;
    }

    /* a new tag on a full table evicts a mark first, which costs a
     * refusal's memory, unmarked, then the least recently fed, of the
     * sender holding the most where the tag names its sender: one
     * delivered first, which costs nothing, then one in flight, a loss */
    if (!hit && g->used >= x->tableSize) {
      if (!(ent = g->refused.head)) {
        unsigned int own;

        own = OWNER(x, buf + pos);
        for (i = 0; i < 256; ++i)
          if (g->held[i] > g->held[own])
            own = i;
        if (!(ent = g->done[own].head))
          ent = g->flight[own].head;
      }
      /* the table holds one at the least, and none refused: a sender's */
      TESTASSERT(ent);
      full = 1;
      back = 1;
      goto evict;
    }
evicted:

    if (!(ent = hit)) {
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
      ++g->held[OWNER(x, ent->tag)];
      LINE_IN(ent, g->flight + OWNER(x, ent->tag));
      goto place;
    }
placed:

    /* delivered: a straggler at an index the train has not seen,
     * counted against it (a repeat ended it above) */
    if (!ent->blob) {
      ++x->c.late;
      ent->present[si] = 1;
      ++ent->received;
      pos = fragEnd;
      if (ent->received < ent->k + ent->m)
        continue;
      goto whole;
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
    LINE_OUT(ent);
    LINE_IN(ent, g->flight + OWNER(x, ent->tag));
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
    if (ent->received < ent->k + ent->m) {
      LINE_OUT(ent);
      LINE_IN(ent, g->done + OWNER(x, ent->tag));
      continue;
    }

    /* the train, delivered or refused, has all its fragments: its entry
     * can tell nothing of a fragment to come, so it goes */
whole:
    full = 0;
    back = 3;
    goto evict;

    /* the decode refused, this context's memory: a loss, as an eviction
     * is, noticed and counted */
drop:
    full = 0;
    back = 3;
    goto evict;

    /* a gate-passed fragment that does not parse ends its datagram,
     * counted */
unparsed:
    ++x->c.shape;
    break;

    /* a refused train's mark, its first fragment's index held */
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
    ent->prefix = 0;
    memcpy(ent->tag, buf + pos, tagSize);
    memset(ent->present, 0, sizeof (ent->present));
    ent->present[si] = 1;
    LINE_IN(ent, &g->refused);
    goto place;

    /* a new entry into the tree where the find of its tag ended, found
     * again where an entry went since */
place:
    if (moved)
      goto seek;
sought:
    nodeIn(&g->root, &ent->node, up, side);
    ++g->used;
    if (!ent->mark)
      goto placed;
    pos = fragEnd;
    continue;

    /* ent evicted, a loss when not yet delivered, unmarked when a mark
     * with fragments to come.  back: 0 the mismatch's, 1 a new tag's, 2 a
     * mark's, 3 the refused decode's or a whole train's, whose fragment is
     * spent */
evict:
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
    if (!ent->mark)
      --g->held[OWNER(x, ent->tag)];
    LINE_OUT(ent);
    nodeOut(&g->root, &ent->node);
    --g->used;
    moved = 1;
    x->free(ent);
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
