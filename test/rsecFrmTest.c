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
 * rsecFrmTest [seed [rounds]] - rsecFrm against what its header says,
 * standing alone.
 *
 *   the wire     one message at a time at each of four declared losses,
 *                every datagram against the one the header's wire
 *                format derives by hand, m the parity worked by hand
 *                for its k at that loss, the parity shards from
 *                rsecEncode, its gate from the callback; and each
 *                delivers once
 *   the streams  seeded runs from two senders' egresses to three
 *                destinations at a round's declared loss, unperturbed,
 *                with a small table, and with loss, duplication,
 *                reordering and corruption: each destination's
 *                datagrams deliver exactly its messages; every delivery
 *                anywhere is a message the test sent, byte for byte, or
 *                a loss notice of one, short of its k, and the counters
 *                agree with what was delivered
 *   the header   by hand, on a clock the test owns and across its wrap:
 *                shard pacing, the pace from Sent, the packed sum, a
 *                packing that skips another address, or one of another
 *                length, and goes on, an exact fit, one tag at an
 *                address in flight once, a datagram held until Sent,
 *                an idle egress, a full table refused once, refusals,
 *                rsecFrmMax taken and a byte past it refused before
 *                the table, at no loss and at a loss that caps k, a
 *                lossPct of 100 refused by each Init, the parity by
 *                hand; a fragment whose m is not its k's parity
 *                refused, built by hand and by an egress of another
 *                loss; a decode, a loss and its notice, the least
 *                recently fed evicted, and under tagOwner the sender's
 *                holding the most, a padding mismatch, a duplicate,
 *                the dedup horizon, dgramMax + 1,
 *                a mixed-sender datagram, what the gate does not say,
 *                the size functions; a fragment that does not parse,
 *                a padding past k, a decode refused memory, and one
 *                tag at addresses of two lengths; every allocation of
 *                each context refused in turn, nothing held past Fini;
 *                a second Sent, the packed pace held to a quarter, a
 *                spent train sent again under tagOwner, and a mark
 *                given up to a refusal
 *   the rule     a caller's parity rule of the tag and k: every
 *                fragment's m the rule's for its tag and k, two tags of
 *                one k at two m, each delivered by an ingress of the
 *                rule and refused by one of the loss, and a train of
 *                the loss refused by the rule's; a rule past 256 refused
 *                at Put; the lossPct of 100 unread under a rule
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include "halfsiphash.h"
#include "rsec.h"
#include "rsecFrm.h"

static unsigned int Checks;
static unsigned int Fails;
static unsigned long Rng = 1;
static unsigned char GateKey[HALFSIPHASH_KEY_SZ];
static const unsigned char Dsts[][5] = {
  {4, 'd', 's', 't', '0'}
 ,{4, 'd', 's', 't', '1'}
 ,{4, 'd', 's', 't', '2'}
};
static struct rsecFrmIgrCtrs Reach;   /* the streams' counters, summed */

#define MAC  HALFSIPHASH_HSH_SZ
#define DLEN (sizeof (Dsts[0]))
#define NDST (sizeof (Dsts) / sizeof (Dsts[0]))

static void
check(
  int ok
 ,const char *fmt
 ,...
){
  va_list ap;

  ++Checks;
  if (ok)
    return;
  ++Fails;
  printf("FAIL: ");
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
  printf("\n");
}

/* xorshift32 */
static unsigned int
rnd(
  unsigned int n
){
  Rng ^= (Rng << 13) & 0xffffffffUL;
  Rng ^= Rng >> 17;
  Rng ^= (Rng << 5) & 0xffffffffUL;
  return (n ? Rng % n : 0);
}

struct cfg {
  const char *name;
  unsigned int dgramMax;
  unsigned int tagSize;
  unsigned int dtgHashSize;
};

/* ac.c's first: the gate, a 7-byte tag */
static struct cfg Cfgs[] = {
  {"gate", 508, 7, MAC}
 ,{"none", 508, 4, 0}
 ,{"small", 48, 3, MAC}
};

/* the keyed tier keys on its ctx */
static void
gateSign(
  void *k
 ,const unsigned char *adr
 ,unsigned char *dst
 ,const unsigned char *src
 ,unsigned int len
){
  (void)adr;
  halfsiphash(src, len, k, dst);
}

static int
gateVrfy(
  void *k
 ,const unsigned char *adr
 ,const unsigned char *mac
 ,const unsigned char *src
 ,unsigned int len
){
  unsigned char h[MAC];

  (void)adr;
  halfsiphash(src, len, k, h);
  return (!memcmp(h, mac, MAC));
}

/* the messages the egress said had left, and whether each was the one */
static struct {
  const unsigned char *msg;
  unsigned int len;
  unsigned int n;
  unsigned int bad;
} Left;

static void
leftCb(
  void *ctx
 ,const unsigned char *msg
 ,unsigned long now
){
  (void)now;
  ++Left.n;
  if (ctx != &Left || memcmp(msg, Left.msg, Left.len))
    ++Left.bad;
}

/* the caller's refusal from a tag, after this many answers of yes */
static unsigned int TagYes;
static unsigned int TagAsked;

static int
refuseTag(
  void *v
 ,const unsigned char *tag
 ,unsigned int si
){
  (void)v;
  (void)tag;
  (void)si;
  ++TagAsked;
  return (TagAsked <= TagYes);
}

/* refuses the first TagNo asks and takes the rest: the caller's answer
 * turning, as a reply's budget does at a tick */
static unsigned int TagNo;

static int
laterTag(
  void *v
 ,const unsigned char *tag
 ,unsigned int si
){
  (void)v;
  (void)tag;
  (void)si;
  ++TagAsked;
  return (TagAsked > TagNo);
}

/* refuses every train of one sequence, the tag's third byte */
static unsigned int TagSeq;

static int
seqTag(
  void *v
 ,const unsigned char *tag
 ,unsigned int si
){
  (void)v;
  (void)si;
  ++TagAsked;
  return (tag[2] != TagSeq);
}

/* a caller's parity rule: by the tag's seq byte and k, seen by the
 * ctx; past 256 where the seq byte is 0xee */
static unsigned int RuleAsked;

static unsigned int
tagRule(
  void *v
 ,const unsigned char *tag
 ,unsigned int k
){
  if (v == &RuleAsked)
    ++RuleAsked;
  if (tag[2] == 0xee)
    return (257 - k);
  return ((tag[2] + k) % 7);
}

/* datagrams or deliveries: [addrlen][addr][...] */
struct item {
  unsigned char *b;
  unsigned int l;
};

struct list {
  struct item *i;
  unsigned int n;
  unsigned int cap;
};

static void
take(
  struct list *t
 ,unsigned char *b
 ,unsigned int l
){
  if (t->n == t->cap) {
    struct item *g;

    if (!(g = realloc(t->i, (t->cap ? 2 * t->cap : 64) * sizeof (*t->i)))) {
      fprintf(stderr, "out of memory at line %d\n", __LINE__);
      exit(2);
    }
    t->i = g;
    t->cap = t->cap ? 2 * t->cap : 64;
  }
  t->i[t->n].b = b;
  t->i[t->n++].l = l;
}

static void
add(
  struct list *t
 ,const unsigned char *b
 ,unsigned int l
){
  unsigned char *c;

  if (!(c = malloc(l ? l : 1))) {
    fprintf(stderr, "out of memory at line %d\n", __LINE__);
    exit(2);
  }
  memcpy(c, b, l);
  take(t, c, l);
}

static void
drop(
  struct list *t
){
  unsigned int i;

  for (i = 0; i < t->n; ++i)
    free(t->i[i].b);
  free(t->i);
  t->i = 0;
  t->n = t->cap = 0;
}

/*
 * realloc as the framers take it, their size an unsigned long, which is
 * another type than size_t where a long is 32 bits; a request of
 * RefuseSize bytes refused, where it is set, and the RefuseAt'th call
 * counted from Calls 0, where that is set.  Live counts the blocks it
 * made that frmFree has not released.
 */
static unsigned long RefuseSize;
static unsigned int RefuseAt;
static unsigned int Calls;
static long Live;

static void *
frmRealloc(
  void *p
 ,unsigned long n
){
  void *q;

  if (RefuseSize && n == RefuseSize)
    return (0);
  if (++Calls == RefuseAt)
    return (0);
  if ((q = realloc(p, n)) && !p)
    ++Live;
  return (q);
}

static void
frmFree(
  void *p
){
  if (p)
    --Live;
  free(p);
}

static void
setEgr(
  struct rsecFrmEgr *x
 ,struct cfg *c
 ,unsigned int tableSize
){
  memset(x, 0, sizeof (*x));
  x->realloc = frmRealloc;
  x->free = free;
  x->dtgHashCtx = GateKey;
  x->dtgHashSign = gateSign;
  x->dgramMax = c->dgramMax;
  x->tagSize = c->tagSize;
  x->tableSize = tableSize;
  x->dtgHashSize = c->dtgHashSize;
}

static void
setIgr(
  struct rsecFrmIgr *x
 ,struct cfg *c
 ,unsigned int tableSize
){
  memset(x, 0, sizeof (*x));
  x->realloc = frmRealloc;
  x->free = free;
  x->dtgHashCtx = GateKey;
  x->dtgHashVrfy = gateVrfy;
  x->dgramMax = c->dgramMax;
  x->tagSize = c->tagSize;
  x->tableSize = tableSize;
  x->dtgHashSize = c->dtgHashSize;
}

/* a message: [Dsts[d]][tag][delay_us][payload], the tag [sender][seq
 * hi][seq lo] and zeros */
static unsigned int
mkMsg(
  unsigned char *b
 ,const struct cfg *c
 ,unsigned int d
 ,unsigned int sender
 ,unsigned int seq
 ,unsigned long delay
 ,unsigned int len
){
  unsigned int p;
  unsigned int i;

  memcpy(b, Dsts[d], DLEN);
  p = DLEN;
  memset(b + p, 0, c->tagSize);
  b[p] = sender;
  b[p + 1] = seq >> 8;
  b[p + 2] = seq;
  p += c->tagSize;
  b[p++] = delay >> 24;
  b[p++] = delay >> 16;
  b[p++] = delay >> 8;
  b[p++] = delay;
  for (i = 0; i < len; ++i)
    b[p++] = rnd(256);
  return (p);
}

/* drain one datagram on the test's clock; 0 when none is scheduled */
static int
drainOne(
  struct rsecFrmEgr *x
 ,unsigned long *now
 ,struct list *out
){
  const unsigned char *d;
  unsigned long due;
  unsigned int l;

  if (!rsecFrmEgrDue(x, &due))
    return (0);
  if (due - *now < ~0UL / 2)
    *now = due;
  if (!(l = rsecFrmEgrGet(x, *now, &d))) {
    check(0, "a datagram due at its Due time");
    return (0);
  }
  add(out, d, l);
  rsecFrmEgrSent(x, *now);
  return (1);
}

/* one message's train, from a fresh egress at lossPct on the test's
 * clock; the message left in b, its length returned */
static unsigned int
train(
  struct list *t
 ,struct cfg *c
 ,unsigned char *b
 ,unsigned int d
 ,unsigned int sender
 ,unsigned int seq
 ,unsigned int lossPct
 ,unsigned int len
){
  struct rsecFrmEgr x;
  unsigned long now;
  unsigned int ml;

  setEgr(&x, c, 4);
  x.lossPct = lossPct;
  ml = mkMsg(b, c, d, sender, seq, 0, len);
  if (!rsecFrmEgrInit(&x) || rsecFrmEgrPut(&x, b, ml, 0) != 1) {
    fprintf(stderr, "a train refused at line %d\n", __LINE__);
    exit(2);
  }
  now = 0;
  while (drainOne(&x, &now, t))
    ;
  rsecFrmEgrFini(&x);
  return (ml);
}

/* a delivery is one of the messages sent, byte for byte, lost 0, or a
 * loss notice under one's address and tag, a count above 0 and no
 * payload */
static int
isSent(
  const struct list *sent
 ,const struct cfg *c
 ,const unsigned char *d
 ,unsigned int l
){
  const unsigned char *o;
  unsigned int h;
  unsigned int i;

  h = DLEN + c->tagSize;
  if (l < h + 1)
    return (0);
  for (i = 0; i < sent->n; ++i) {
    o = sent->i[i].b;
    if (memcmp(d, o, h))
      continue;
    if (d[h] && l == h + 1)
      return (1);
    if (!d[h] && l - (h + 1) == sent->i[i].l - (h + 4) && !memcmp(d + h + 1, o + h + 4, l - (h + 1)))
      return (1);
  }
  return (0);
}

static void
newIgr(
  struct cfg *c
 ,unsigned int lossPct
 ,unsigned int tableSize
 ,const struct list *in
 ,struct list *out
 ,struct rsecFrmIgrCtrs *ctrs
){
  struct rsecFrmIgr y;
  unsigned int i;

  setIgr(&y, c, tableSize);
  y.lossPct = lossPct;
  if (!rsecFrmIgrInit(&y)) {
    fprintf(stderr, "init failed\n");
    exit(2);
  }
  for (i = 0; i < in->n; ++i) {
    unsigned char *d;
    unsigned int l;

    check(rsecFrmIgrPut(&y, in->i[i].b, in->i[i].b + 1 + in->i[i].b[0], in->i[i].l - 1 - in->i[i].b[0]) == 1
       , "%s: Put with nothing left to Get", c->name);
    while ((d = rsecFrmIgrGet(&y, &l)))
      take(out, d, l);
  }
  *ctrs = y.c;
  rsecFrmIgrFini(&y);
}

/* what a round sent: each message's tag, its payload and its k */
struct corpus {
  unsigned char *pay[16];
  unsigned int len[16];
  unsigned int dst[16];
  unsigned int snd[16];
  unsigned int seq[16];
  unsigned int k[16];
  unsigned int n;
};

/*
 * A stream through the ingress at the round's lossPct, judged on what it
 * must be whatever the stream: every delivery a message the corpus holds
 * under its tag, byte for byte, lost 0, or a loss notice of one, the
 * fragments its entry held, above 0 and under its k (a decode refused
 * memory is the only loss of k, and nothing here refuses); the counters
 * the deliveries; with every message's train whole (all), every message
 * delivered.
 */
static void
selfCheck(
  struct cfg *c
 ,unsigned int lossPct
 ,unsigned int r
 ,const char *what
 ,unsigned int tableSize
 ,const struct list *s
 ,const struct corpus *cp
 ,int all
){
  struct list b;
  struct rsecFrmIgrCtrs bc;
  unsigned char seen[16];
  unsigned int p;
  unsigned int nm;
  unsigned int nl;
  unsigned int i;
  unsigned int j;
  int ok;

  memset(&b, 0, sizeof (b));
  memset(seen, 0, sizeof (seen));
  newIgr(c, lossPct, tableSize, s, &b, &bc);
  p = DLEN + c->tagSize;
  for (ok = 1, nm = nl = 0, i = 0; ok && i < b.n; ++i) {
    const unsigned char *d;
    unsigned int lost;

    d = b.i[i].b;
    for (j = 0; j < NDST && memcmp(d, Dsts[j], DLEN); ++j)
      ;
    if (j == NDST || b.i[i].l < p + 1) {
      ok = 0;
      break;
    }
    lost = d[p];
    for (j = 0; j < cp->n; ++j) {
      if (cp->snd[j] != d[DLEN] || cp->seq[j] >> 8 != d[DLEN + 1] || (cp->seq[j] & 0xff) != d[DLEN + 2])
        continue;
      if (lost && b.i[i].l == p + 1 && lost < cp->k[j])
        break;                          /* a loss notice of it */
      if (!lost && b.i[i].l == p + 1 + cp->len[j]
       && !memcmp(d + p + 1, cp->pay[j], cp->len[j]))
        break;                          /* it */
    }
    if (j == cp->n)
      ok = 0;
    else if (lost)
      ++nl;
    else {
      ++nm;
      seen[j] = 1;
    }
  }
  check(ok, "%s round %u %s: delivery %u of %u is no message sent nor a loss of one", c->name, r, what, i, b.n);
  check(nm == bc.msg && nl == bc.evict && bc.dcd <= bc.msg
     , "%s round %u %s: counters msg %u evict %u dcd %u, delivered %u messages %u losses"
     , c->name, r, what, bc.msg, bc.evict, bc.dcd, nm, nl);
  if (all) {
    for (j = 0; j < cp->n && seen[j]; ++j)
      ;
    check(j == cp->n, "%s round %u %s: message %u of %u never delivered", c->name, r, what, j, cp->n);
  }
  Reach.frg += bc.frg;
  Reach.hash += bc.hash;
  Reach.dup += bc.dup;
  Reach.late += bc.late;
  Reach.msg += bc.msg;
  Reach.dcd += bc.dcd;
  Reach.evict += bc.evict;
  drop(&b);
}

/* percents a datagram: lost, duplicated, swapped with the one before, a
 * byte flipped; with none lost or flipped every train is whole */
static const struct perturb {
  const char *name;
  unsigned int loss;
  unsigned int dup;
  unsigned int swap;
  unsigned int bad;
} Perturbs[] = {
  {"loss 10", 10, 0, 0, 0}
 ,{"dup 30 swap 20", 0, 30, 20, 0}
 ,{"loss 30", 30, 0, 0, 0}
 ,{"loss 5 dup 10 swap 20 bad 10", 5, 10, 20, 10}
};

int
main(
  int argc
 ,char *argv[]
){
  unsigned int rounds;
  unsigned int ci;
  unsigned int r;
  unsigned int i;

  Rng = argc > 1 ? strtoul(argv[1], 0, 0) : 20261015UL;
  if (!(Rng &= 0xffffffffUL))
    Rng = 1;
  rounds = argc > 2 ? strtoul(argv[2], 0, 0) : 50;
  printf("rsecFrmTest seed %lu rounds %u\n", Rng, rounds);
  for (i = 0; i < sizeof (GateKey); ++i)
    GateKey[i] = rnd(256);

  for (ci = 0; ci < sizeof (Cfgs) / sizeof (Cfgs[0]); ++ci) {
    /*
     * The declared losses, and by hand each one's parity, (k x loss +
     * (100 - loss) / 2) / (100 - loss), at the k of lens below (0, 1,
     * shard - 1 and shard are k 1, shard + 1 k 2, 5 x shard + 2 k 6, the
     * last rsecFrmMax's, the most k whose k + m is within 256):
     *   loss 0   m 0 at every k; the longest k 256
     *   loss 10  (10k + 45) / 90: k 1 55/90 = 0, k 2 65/90 = 0, k 6
     *            105/90 = 1; the longest k 230, 2345/90 = 26, 256 (k 231
     *            is 2355/90 = 26, 257)
     *   loss 50  (50k + 25) / 50 = k: k 1 1, k 2 2, k 6 6; the longest
     *            k 128, m 128 (k 129 is 258)
     *   loss 90  (90k + 5) / 10 = 9k: k 1 9, k 2 18, k 6 54; the longest
     *            k 25, m 225 (k 26 is 260)
     */
    static const unsigned int ls[] = {0, 10, 50, 90};
    static const unsigned int lk[] = {256, 230, 128, 25};
    static const unsigned char lm[][sizeof (ls) / sizeof (ls[0])] = {
      {0, 0, 1, 9}
     ,{0, 0, 1, 9}
     ,{0, 0, 1, 9}
     ,{0, 0, 1, 9}
     ,{0, 0, 2, 18}
     ,{0, 1, 6, 54}
     ,{0, 26, 128, 225}
    };
    struct cfg *c;
    struct rsecFrmEgr x;
    struct rsecFrmIgr y;
    unsigned char *b;
    unsigned char *w;
    unsigned int lens[sizeof (lm) / sizeof (lm[0])];
    unsigned int shard;
    unsigned int mx;
    unsigned int li;
    unsigned int lo;
    unsigned int seq;

    c = &Cfgs[ci];
    shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
    mx = rsecFrmMax(c->dgramMax, c->tagSize, c->dtgHashSize, 0);
    if (!(b = malloc(DLEN + c->tagSize + 4 + mx)) || !(w = malloc((unsigned long)256 * (1 + 255 + c->dgramMax)))) {
      fprintf(stderr, "out of memory at line %d\n", __LINE__);
      exit(2);
    }

    /* one message at a time, no delay, at each loss: every datagram the
     * one the header's wire format derives, its m the loss's parity of
     * its k, and each delivers once */
    lens[0] = 0;
    lens[1] = 1;
    lens[2] = shard - 1;
    lens[3] = shard;
    lens[4] = shard + 1;
    lens[5] = 5 * shard + 2;
    seq = 0;
    for (lo = 0; lo < sizeof (ls) / sizeof (ls[0]); ++lo) {
      lens[6] = rsecFrmMax(c->dgramMax, c->tagSize, c->dtgHashSize, ls[lo]);
      check(lens[6] == lk[lo] * shard, "%s: loss %u: rsecFrmMax %u, k %u by hand", c->name, ls[lo], lens[6], lk[lo]);
      setEgr(&x, c, 4);
      x.lossPct = ls[lo];
      setIgr(&y, c, 16);
      y.lossPct = ls[lo];
      if (!rsecFrmEgrInit(&x) || !rsecFrmIgrInit(&y)) {
        fprintf(stderr, "init failed\n");
        exit(2);
      }
      for (li = 0; li < sizeof (lens) / sizeof (lens[0]); ++li) {
        const unsigned char *dp[256];
        unsigned char *pp[256];
        struct list nw;
        struct list dl;
        unsigned long now;
        unsigned int stride;
        unsigned int hl;
        unsigned int ml;
        unsigned int k;
        unsigned int km;
        unsigned int mm;
        unsigned int sz;
        unsigned int pad;
        unsigned int p;
        int same;

        memset(&nw, 0, sizeof (nw));
        memset(&dl, 0, sizeof (dl));
        ml = mkMsg(b, c, 0, 1, ++seq, 0, lens[li]);
        k = lens[li] ? (lens[li] + shard - 1) / shard : 1;
        mm = lm[li][lo];
        km = k + mm;
        now = 0;
        check(rsecFrmEgrPut(&x, b, ml, now) == 1, "%s: loss %u: Put len %u", c->name, ls[lo], lens[li]);
        while (drainOne(&x, &now, &nw));
        check(nw.n == km, "%s: loss %u len %u: %u datagrams, k + m is %u", c->name, ls[lo], lens[li], nw.n, km);
        /* the wire by hand: [Dst][tag][k-1][m][si][pad][shard_len_vlq]
         * [shard], then the GATE, shard i of k data shards zero-padded
         * and m parity shards */
        p = DLEN + c->tagSize;
        sz = lens[li] ? (lens[li] + k - 1) / k : 0;
        pad = k * sz - lens[li];
        hl = p + 4 + (sz < 128 ? 1 : 2);
        stride = hl + sz + c->dtgHashSize;
        memset(w, 0, (unsigned long)km * stride);
        for (i = 0; i < km; ++i) {
          unsigned char *q;

          q = w + (unsigned long)i * stride;
          memcpy(q, b, p);
          q[p] = k - 1;
          q[p + 1] = mm;
          q[p + 2] = i;
          q[p + 3] = pad;
          if (sz < 128)
            q[p + 4] = sz;
          else {
            q[p + 4] = 0x80 | ((sz - 1) >> 7);
            q[p + 5] = (sz - 1) & 0x7f;
          }
          if (i < k) {
            if (i * sz < lens[li])
              memcpy(q + hl, b + p + 4 + i * sz, lens[li] - i * sz < sz ? lens[li] - i * sz : sz);
            dp[i] = q + hl;
          } else
            pp[i - k] = q + hl;
        }
        if (mm && sz)
          rsecEncode(dp, pp, sz, k, mm);
        for (same = 1, i = 0; i < km; ++i) {
          unsigned char *q;
          unsigned int fl;

          q = w + (unsigned long)i * stride;
          fl = hl + sz - DLEN;
          if (c->dtgHashSize)
            gateSign(GateKey, q, q + DLEN + fl, q + DLEN, fl);
          if (i >= nw.n || nw.i[i].l != stride || memcmp(nw.i[i].b, q, stride))
            same = 0;
        }
        check(same, "%s: loss %u len %u m %u: every datagram the wire format's, byte for byte", c->name, ls[lo], lens[li], mm);
        for (i = 0; i < nw.n; ++i) {
          unsigned char *d;
          unsigned int l;

          rsecFrmIgrPut(&y, nw.i[i].b, nw.i[i].b + 1 + nw.i[i].b[0], nw.i[i].l - 1 - nw.i[i].b[0]);
          while ((d = rsecFrmIgrGet(&y, &l)))
            take(&dl, d, l);
        }
        check(dl.n == 1 && dl.i[0].l == p + 1 + lens[li]
           && !memcmp(dl.i[0].b, b, p) && !dl.i[0].b[p]
           && !memcmp(dl.i[0].b + p + 1, b + p + 4, lens[li])
           , "%s: loss %u len %u: delivered once, lost 0", c->name, ls[lo], lens[li]);
        drop(&nw);
        drop(&dl);
      }
      check(!y.c.shape, "%s: loss %u: every fragment its k's parity at the ingress, shape %u", c->name, ls[lo], y.c.shape);
      rsecFrmEgrFini(&x);
      rsecFrmIgrFini(&y);
    }
    free(w);

    /*
     * The rounds: at a declared loss each round, each of two senders'
     * egresses Puts a seeded run of messages to three destinations,
     * draining as it goes, and the two streams interleave.  Unperturbed
     * with distinct tags, each destination's datagrams delivered at its
     * own ingress are exactly its messages; then the stream and its
     * perturbations against the reference.
     */
    for (r = 0; r < rounds; ++r) {
      /* 99 the most parity: k 1 m 99, k 2 m 198, the longest */
      static const unsigned int rl[] = {0, 10, 20, 50, 90, 99};
      struct rsecFrmEgr xs[2];
      struct corpus cp;
      struct list st[2];
      struct list s;
      unsigned long now[2];
      unsigned int sent[2];
      unsigned int lastSeq[2];
      unsigned int lastLen[2];
      unsigned int lastIdx[2];
      unsigned int nMsg;
      unsigned int loss;
      unsigned int mr;
      unsigned int j;
      int distinct;

      memset(st, 0, sizeof (st));
      memset(&s, 0, sizeof (s));
      loss = rl[rnd(sizeof (rl) / sizeof (rl[0]))];
      mr = rsecFrmMax(c->dgramMax, c->tagSize, c->dtgHashSize, loss);
      for (j = 0; j < 2; ++j) {
        setEgr(&xs[j], c, 1 + rnd(4));
        xs[j].lossPct = loss;
        if (!rsecFrmEgrInit(&xs[j])) {
          fprintf(stderr, "init failed\n");
          exit(2);
        }
        now[j] = 0;
        sent[j] = 0;
        lastSeq[j] = 0;
        lastLen[j] = 0;
        lastIdx[j] = 0;
      }
      nMsg = 2 + rnd(sizeof (cp.pay) / sizeof (cp.pay[0]) - 1);
      cp.n = nMsg;
      seq = 0;
      distinct = 1;
      for (i = 0; i < nMsg; ++i) {
        unsigned long delay;
        unsigned int len;
        unsigned int q;
        unsigned int d;
        unsigned int ml;
        int rc;

        j = rnd(2);
        switch (rnd(8)) {
        case 0: len = 0; break;
        case 1: len = 1 + rnd(3); break;
        case 2: len = shard - 1 + rnd(3); break;
        case 3: len = 2 * shard + rnd(shard); break;
        case 4: len = rnd(mr / 8 + 1); break;
        default: len = rnd(4 * shard); break;
        }
        if (len > mr)
          len = mr;
        delay = rnd(3) ? 0 : rnd(2000);
        d = rnd(NDST);
        q = ++seq;
        /* a re-send under the last tag: the same length, or within k;
         * at the same length the same bytes, as a re-send is */
        rc = 0;
        if (lastSeq[j] && !rnd(6)) {
          rc = 1;
          q = lastSeq[j];
          len = rnd(2) ? lastLen[j] : lastLen[j] + rnd(3);
          if (len > mr)
            len = mr;
          distinct = 0;
        }
        lastSeq[j] = q;
        lastLen[j] = len;
        ml = mkMsg(b, c, d, j, q, delay, len);
        if (rc && len == cp.len[lastIdx[j]])
          memcpy(b + DLEN + c->tagSize + 4, cp.pay[lastIdx[j]], len);
        lastIdx[j] = i;
        cp.len[i] = len;
        cp.dst[i] = d;
        cp.snd[i] = j;
        cp.seq[i] = q;
        cp.k[i] = len ? (len + shard - 1) / shard : 1;
        if (!(cp.pay[i] = malloc(len ? len : 1))) {
          fprintf(stderr, "out of memory at line %d\n", __LINE__);
          exit(2);
        }
        memcpy(cp.pay[i], b + DLEN + c->tagSize + 4, len);
        while (!(rc = rsecFrmEgrPut(&xs[j], b, ml, now[j])))
          if (!drainOne(&xs[j], &now[j], &st[j]))
            break;
        /* 2: its tag still in the table, the re-send not taken */
        check(rc == 1 || (rc == 2 && q == lastSeq[j] && q != seq), "%s round %u loss %u: Put len %u", c->name, r, loss, len);
        if (rc == 1)
          ++sent[j];
        for (q = rnd(4); q; --q)
          drainOne(&xs[j], &now[j], &st[j]);
      }
      for (j = 0; j < 2; ++j) {
        while (drainOne(&xs[j], &now[j], &st[j]));
        check(xs[j].c.msg == sent[j], "%s round %u: sender %u: %u messages Sent, %u Put", c->name, r, j, xs[j].c.msg, sent[j]);
        rsecFrmEgrFini(&xs[j]);
      }
      /* interleave, each stream in its own order */
      for (i = j = 0; i < st[0].n || j < st[1].n;)
        if (j >= st[1].n || (i < st[0].n && rnd(2))) {
          take(&s, st[0].i[i].b, st[0].i[i].l);
          ++i;
        } else {
          take(&s, st[1].i[j].b, st[1].i[j].l);
          ++j;
        }
      free(st[0].i);
      free(st[1].i);

      if (distinct) {
        unsigned int got;
        unsigned int d;

        for (got = 0, d = 0; d < NDST; ++d) {
          struct list sd;
          struct list dd;
          struct rsecFrmIgrCtrs dc;
          unsigned int want;
          unsigned int at;

          memset(&sd, 0, sizeof (sd));
          memset(&dd, 0, sizeof (dd));
          for (i = 0; i < s.n; ++i)
            if (!memcmp(s.i[i].b, Dsts[d], DLEN))
              take(&sd, s.i[i].b, s.i[i].l);
          newIgr(c, loss, 64, &sd, &dd, &dc);
          for (want = 0, i = 0; i < nMsg; ++i)
            want += cp.dst[i] == d;
          check(dd.n == want && !dc.dcd && !dc.evict && !dc.dup && !dc.hash && !dc.shape
             , "%s round %u loss %u: destination %u: %u of %u messages, clean", c->name, r, loss, d, dd.n, want);
          for (at = 0; at < dd.n; ++at) {
            const unsigned char *t;

            t = dd.i[at].b + DLEN;
            for (i = 0; i < nMsg; ++i)
              if (cp.snd[i] == t[0] && cp.seq[i] >> 8 == t[1] && (cp.seq[i] & 0xff) == t[2])
                break;
            check(i < nMsg && cp.dst[i] == d && dd.i[at].l == DLEN + c->tagSize + 1 + cp.len[i]
               && !dd.i[at].b[DLEN + c->tagSize]
               && !memcmp(dd.i[at].b + DLEN + c->tagSize + 1, cp.pay[i], cp.len[i])
               , "%s round %u: destination %u delivered its own message", c->name, r, d);
          }
          got += dd.n;
          free(sd.i);
          drop(&dd);
        }
        check(got == nMsg, "%s round %u: %u of %u messages, each at its destination", c->name, r, got, nMsg);
      }
      selfCheck(c, loss, r, "table 64", 64, &s, &cp, distinct);
      selfCheck(c, loss, r, "table 2", 2, &s, &cp, 0);
      for (j = 0; j < sizeof (Perturbs) / sizeof (Perturbs[0]); ++j) {
        const struct perturb *pt;
        struct list p;

        pt = &Perturbs[j];
        memset(&p, 0, sizeof (p));
        for (i = 0; i < s.n; ++i) {
          if (rnd(100) < pt->loss)
            continue;
          add(&p, s.i[i].b, s.i[i].l);
          /* a flip with no keyed tier is a message the test never sent */
          if (rnd(100) < pt->bad && c->dtgHashSize) {
            unsigned int w;

            w = 1 + p.i[p.n - 1].b[0];
            if (p.i[p.n - 1].l > w + c->dtgHashSize) {
              unsigned char *q;
              unsigned int ql;

              q = p.i[p.n - 1].b + w;
              ql = p.i[p.n - 1].l - w - c->dtgHashSize;
              q[rnd(ql)] ^= 1 + rnd(255);
            }
          }
          if (rnd(100) < pt->dup)
            add(&p, s.i[i].b, s.i[i].l);
          if (p.n > 1 && rnd(100) < pt->swap) {
            struct item t;

            t = p.i[p.n - 1];
            p.i[p.n - 1] = p.i[p.n - 2];
            p.i[p.n - 2] = t;
          }
        }
        if (!pt->loss && !pt->bad)
          selfCheck(c, loss, r, pt->name, 64, &p, &cp, distinct);
        else
          selfCheck(c, loss, r, pt->name, 1 + rnd(8), &p, &cp, 0);
        drop(&p);
      }
      for (i = 0; i < nMsg; ++i)
        free(cp.pay[i]);
      drop(&s);
    }
    free(b);
  }

  /* the header, by hand, on the "none" tiers */
  {
    static const unsigned long t0s[] = {0, ~0UL - 1500};
    struct cfg *c;
    struct rsecFrmEgr x;
    struct rsecFrmIgr y;
    struct rsecFrmIgrCtrs yc;
    struct list s;
    struct list d;
    const unsigned char *g;
    const unsigned char *g2;
    unsigned char *b;
    unsigned char *m;
    unsigned long due;
    unsigned long now;
    unsigned long t0;
    unsigned int shard;
    unsigned int ml;
    unsigned int l;
    unsigned int l2;
    unsigned int p;
    unsigned int ti;
    int rc;

    c = &Cfgs[1];
    shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
    if (!(b = malloc(DLEN + c->tagSize + 4 + 256 * shard + 1))) {
      fprintf(stderr, "out of memory at line %d\n", __LINE__);
      exit(2);
    }
    memset(&s, 0, sizeof (s));
    memset(&d, 0, sizeof (d));
    /* a datagram's first fragment: [k-1][m][si] at p; a delivery's lost
     * byte at p */
    p = DLEN + c->tagSize;

    /* pacing, from 0 and across the clock's wrap: k 3, m 1 at loss 20
     * ((3 x 20 + 40) / 80 = 1), 1000us; shard i due at (i + 1) x 1000,
     * and no sooner than the last Sent plus its delay; the pace runs
     * from the Sent, not the Get */
    for (ti = 0; ti < sizeof (t0s) / sizeof (t0s[0]); ++ti) {
      t0 = t0s[ti];
      setEgr(&x, c, 4);
      x.lossPct = 20;
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 1000, 3 * shard);
      check(rsecFrmEgrPut(&x, b, ml, t0) == 1, "pacing %u: Put", ti);
      check(rsecFrmEgrDue(&x, &due) && due == t0 + 1000, "pacing %u: first due + 1000, got + %lu", ti, due - t0);
      check(!rsecFrmEgrGet(&x, t0 + 999, &g), "pacing %u: nothing at + 999", ti);
      check(rsecFrmEgrGet(&x, t0 + 1000, &g) && g[p + 2] == 0, "pacing %u: shard 0 at + 1000", ti);
      rsecFrmEgrSent(&x, t0 + 1000);
      check(rsecFrmEgrDue(&x, &due) && due == t0 + 2000, "pacing %u: second due + 2000, got + %lu", ti, due - t0);
      check(rsecFrmEgrGet(&x, t0 + 2000, &g) && g[p + 2] == 1, "pacing %u: shard 1 at + 2000", ti);
      rsecFrmEgrSent(&x, t0 + 2500);
      check(rsecFrmEgrDue(&x, &due) && due == t0 + 3500, "pacing %u: third due from the Sent, + 2500 + 1000, got + %lu", ti, due - t0);
      check(!rsecFrmEgrGet(&x, t0 + 3499, &g), "pacing %u: nothing at + 3499", ti);
      check(rsecFrmEgrGet(&x, t0 + 3500, &g) && g[p + 2] == 2, "pacing %u: shard 2 at + 3500", ti);
      rsecFrmEgrSent(&x, t0 + 3500);
      check(rsecFrmEgrDue(&x, &due) && due == t0 + 4500, "pacing %u: parity due + 4500, got + %lu", ti, due - t0);
      check(rsecFrmEgrGet(&x, t0 + 4500, &g) && g[p + 2] == 3, "pacing %u: shard 3, the parity", ti);
      /* held: the same datagram until Sent, due at once */
      check(rsecFrmEgrGet(&x, t0 + 9000, &g2) && g2 == g, "held %u: Get again, the same datagram", ti);
      check(rsecFrmEgrDue(&x, &due) && due == t0 + 9000, "held %u: due at its last Get, got + %lu", ti, due - t0);
      check(x.c.frg == 3 && !x.c.msg, "held %u: nothing counted until Sent, frg %u msg %u", ti, x.c.frg, x.c.msg);
      rsecFrmEgrSent(&x, t0 + 4500);
      check(!rsecFrmEgrDue(&x, &due), "pacing %u: nothing left", ti);
      check(x.c.msg == 1 && x.c.frg == 4, "pacing %u: msg 1 frg 4, got %u %u", ti, x.c.msg, x.c.frg);
      check(x.c.wait == 4500, "pacing %u: the longest wait, Put to its last shard Sent, 4500us, got %lu", ti, x.c.wait);
      /* idle past half the clock beyond the pace's end: the pace is
       * long spent, never read as a time still ahead (k 1, m (20 + 40)
       * / 80 = 0) */
      now = t0 + 4500 + 1000 + ~0UL / 2 + 100;
      ml = mkMsg(b, c, 0, 0, 2, 0, 10);
      rsecFrmEgrPut(&x, b, ml, now);
      check(rsecFrmEgrDue(&x, &due) && due == now && rsecFrmEgrGet(&x, now, &g)
         , "idle %u: after half the clock, due at once", ti);
      rsecFrmEgrSent(&x, now);
      rsecFrmEgrFini(&x);
    }

    /* packing: at 100 only the shard due then; at 300 the two due then
     * ride one datagram, and the next waits their delays' sum, 600 */
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 100, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 0, 2, 300, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 0, 3, 300, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    check(rsecFrmEgrDue(&x, &due) && due == 100, "packing: due 100, got %lu", due);
    l = rsecFrmEgrGet(&x, 100, &g);
    check(l == DLEN + c->tagSize + 5 + 10, "packing: at 100 the one shard due, %u bytes", l);
    rsecFrmEgrSent(&x, 100);
    check(rsecFrmEgrDue(&x, &due) && due == 300, "packing: then due 300, got %lu", due);
    l = rsecFrmEgrGet(&x, 300, &g);
    check(l == DLEN + 2 * (c->tagSize + 5 + 10), "packing: two fragments in one datagram, %u bytes", l);
    rsecFrmEgrSent(&x, 300);
    check(!rsecFrmEgrDue(&x, &due) && x.c.msg == 3 && x.c.frg == 3, "packing: all three messages Sent");
    ml = mkMsg(b, c, 0, 0, 4, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 300);
    check(rsecFrmEgrDue(&x, &due) && due == 900, "packing: next waits the sum, due 900, got %lu", due);
    rsecFrmEgrFini(&x);

    /* packing by address: A and C to destination 0, B between them to
     * 1, all due: A and C ride together past B, and B alone to its own */
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 1, 0, 2, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 0, 3, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    l = rsecFrmEgrGet(&x, 0, &g);
    check(l == DLEN + 2 * (c->tagSize + 5 + 10) && !memcmp(g, Dsts[0], DLEN)
       && g[DLEN + 2] == 1 && g[DLEN + c->tagSize + 5 + 10 + 2] == 3
       , "address: A and C to destination 0, past B");
    rsecFrmEgrSent(&x, 0);
    l = rsecFrmEgrGet(&x, 0, &g);
    check(l == DLEN + c->tagSize + 5 + 10 && !memcmp(g, Dsts[1], DLEN) && g[DLEN + 2] == 2
       , "address: B alone to destination 1");
    rsecFrmEgrSent(&x, 0);
    rsecFrmEgrFini(&x);

    /* packing by address length: D to 255 of 'a', then A and C to the
     * 1-byte address "a" and B between them to 16 of 'a', all due: D
     * alone, A and C together past B, B alone.  The length byte differs
     * first, so the compare alone would skip the others too; the length
     * test keeps D's 256-byte compare off entries shorter than that,
     * whose buffers it would pass (seen only under -fsanitize=address) */
    {
      unsigned char t[DLEN + 7 + 4 + 10];
      unsigned int al;
      unsigned int tl;
      unsigned int fl;
      unsigned int ai;

      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      for (ti = 0; ti <= 3; ++ti) {
        tl = mkMsg(t, c, 0, 0, ti ? ti : 4, 0, 10);
        al = !ti ? 255 : ti == 2 ? 16 : 1;
        b[0] = al;
        memset(b + 1, 'a', al);
        memcpy(b + 1 + al, t + DLEN, tl - DLEN);
        check(rsecFrmEgrPut(&x, b, 1 + al + tl - DLEN, 0) == 1, "address length: Put %u to a %u-byte address", ti, al);
      }
      fl = c->tagSize + 5 + 10;
      l = rsecFrmEgrGet(&x, 0, &g);
      for (ai = 1; ai <= 255 && l > 255 && g[ai] == 'a'; ++ai)
        ;
      check(l == 256 + fl && g[0] == 255 && ai == 256 && g[256 + 2] == 4, "address length: D alone to the 255-byte address");
      rsecFrmEgrSent(&x, 0);
      l = rsecFrmEgrGet(&x, 0, &g);
      check(l == 2 + 2 * fl && g[0] == 1 && g[1] == 'a' && g[2 + 2] == 1 && g[2 + fl + 2] == 3
         , "address length: A and C to the 1-byte address, past B");
      rsecFrmEgrSent(&x, 0);
      l = rsecFrmEgrGet(&x, 0, &g);
      for (ai = 1; ai <= 16 && l > 16 && g[ai] == 'a'; ++ai)
        ;
      check(l == 17 + fl && g[0] == 16 && ai == 17 && g[17 + 2] == 2, "address length: B alone to the 16-byte address");
      rsecFrmEgrSent(&x, 0);
      check(!rsecFrmEgrDue(&x, &due), "address length: all four Sent");
      rsecFrmEgrFini(&x);
    }

    /* an exact fit: fragments of 210 and 298 bytes fill 508; one byte
     * more and they do not */
    for (ti = 0; ti < 2; ++ti) {
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 0, 200);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 2, 0, 288 + ti);
      rsecFrmEgrPut(&x, b, ml, 0);
      l = rsecFrmEgrGet(&x, 0, &g);
      rsecFrmEgrSent(&x, 0);
      check(ti ? l == DLEN + c->tagSize + 6 + 200 : l == DLEN + c->dgramMax
         , "fit: %s, %u bytes", ti ? "one byte over, apart" : "exactly, together", l);
      rsecFrmEgrFini(&x);
    }

    /* one tag at an address in flight once */
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1 && rsecFrmEgrPut(&x, b, ml, 0) == 2 && x.c.again == 1
       , "one tag: a second Put while the first is in the table is not taken");
    ml = mkMsg(b, c, 1, 0, 1, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1, "one tag: the same tag to another address is taken");
    l = rsecFrmEgrGet(&x, 0, &g);
    rsecFrmEgrSent(&x, 0);
    l2 = rsecFrmEgrGet(&x, 0, &g);
    rsecFrmEgrSent(&x, 0);
    check(l == DLEN + c->tagSize + 5 + 10 && l == l2 && x.c.frg == 2 && x.c.msg == 2
       , "one tag: one datagram each address");
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1 && x.c.again == 1, "one tag: taken again once the first is Sent");
    rsecFrmEgrFini(&x);

    /* Again answers what a Put would, from the prefix alone, counted as
     * that Put's: a message past rsecFrmMax under the tag, which a Put
     * refuses before the table, is not Again's to judge */
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    check(!rsecFrmEgrAgain(&x, b) && !x.c.again, "Again: none in the table, 0, again %u", x.c.again);
    rsecFrmEgrPut(&x, b, ml, 0);
    check(rsecFrmEgrAgain(&x, b) && x.c.again == 1, "Again: the tag in flight, 1 and counted, again %u", x.c.again);
    ml = mkMsg(b, c, 0, 0, 1, 0, 256 * shard + 1);
    check(rsecFrmEgrAgain(&x, b) && x.c.again == 2, "Again: the prefix alone, its message's length unread");
    ml = mkMsg(b, c, 1, 0, 1, 0, 10);
    check(!rsecFrmEgrAgain(&x, b) && x.c.again == 2, "Again: the same tag to another address, 0");
    ml = mkMsg(b, c, 0, 0, 2, 0, 10);
    check(!rsecFrmEgrAgain(&x, b) && x.c.again == 2, "Again: another tag to the address, 0");
    rsecFrmEgrGet(&x, 0, &g);
    rsecFrmEgrSent(&x, 0);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    check(!rsecFrmEgrAgain(&x, b) && rsecFrmEgrPut(&x, b, ml, 0) == 1 && x.c.again == 2
       , "Again: 0 once its last shard is Sent, and the Put taken");
    rsecFrmEgrFini(&x);

    /* a full table: refused, counted once a run of refusals */
    setEgr(&x, c, 2);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 0, 2, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 0, 3, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 0 && rsecFrmEgrPut(&x, b, ml, 0) == 0 && x.c.full == 1
       , "full: refused twice, counted once, full %u", x.c.full);
    check(rsecFrmEgrGet(&x, 0, &g) == DLEN + 2 * (c->tagSize + 5 + 10), "full: the two packed");
    check(rsecFrmEgrPut(&x, b, ml, 0) == 0, "full: a slot frees at Sent, not at Get");
    rsecFrmEgrSent(&x, 0);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1 && x.c.full == 1, "full: taken after the Sent");
    ml = mkMsg(b, c, 0, 0, 4, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1, "full: the second slot the Sent freed");
    ml = mkMsg(b, c, 0, 0, 5, 0, 10);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 0 && x.c.full == 2, "full: the next run counted, full %u", x.c.full);
    rsecFrmEgrFini(&x);

    /* refusals, and the longest message at no loss: rsecFrmMax is 256
     * shards, taken, and a byte past it refused */
    setEgr(&x, c, 2);
    rsecFrmEgrInit(&x);
    check(rsecFrmEgrPut(&x, b, 0, 0) == -1, "refused: empty");
    check(rsecFrmEgrPut(&x, b, p + 3, 0) == -1, "refused: short of the delay");
    ml = mkMsg(b, c, 0, 0, 1, 0, 0);
    check(ml == p + 4 && rsecFrmEgrPut(&x, b, ml, 0) == 1, "taken: an empty message, its prefix and the delay");
    check(rsecFrmEgrGet(&x, 0, &g) == p + 5 && !g[p] && !g[p + 1], "taken: the empty message, k 1 m 0, one shard of no bytes");
    rsecFrmEgrSent(&x, 0);
    ml = mkMsg(b, c, 0, 0, 1, 0, 256 * shard + 1);
    check(rsecFrmEgrPut(&x, b, ml, 0) == -1, "refused: a byte past rsecFrmMax at loss 0");
    ml = mkMsg(b, c, 0, 0, 1, 0, 256 * shard);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1, "taken: rsecFrmMax at loss 0, k 256");
    for (rc = 1, i = 0; rsecFrmEgrGet(&x, 0, &g); ++i) {
      if (g[p] != 255 || g[p + 1])
        rc = 0;
      rsecFrmEgrSent(&x, 0);
    }
    check(rc && i == 256, "taken: k 256 m 0 on the wire, 256 shards, got %u", i);
    /* a train whose schedule passes a quarter of the clock: refused
     * where an unsigned long cannot hold 256 delays of 2^32 - 1 us (32
     * bits), taken where it can */
    ml = mkMsg(b, c, 0, 0, 2, 0xffffffffUL, 256 * shard);
    rc = rsecFrmEgrPut(&x, b, ml, 0);
    check(rc == (256 > ~0UL / 4 / 0xffffffffUL ? -1 : 1), "a quarter: Put k 256 m 0 at 2^32 - 1 us %s, got %d",
          256 > ~0UL / 4 / 0xffffffffUL ? "refused" : "taken", rc);
    rsecFrmEgrFini(&x);
    /* a loss that caps k: at 10, k 230 leaves with (2300 + 45) / 90 = 26,
     * 256 shards, and k 231 with (2310 + 45) / 90 = 26, 257, so a byte
     * past 230 shards is refused, and before the table is looked at:
     * under a tag in flight it is not 2, on a full table not 0 */
    setEgr(&x, c, 1);
    x.lossPct = 10;
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 230 * shard + 1);
    check(rsecFrmEgrPut(&x, b, ml, 0) == -1, "refused: a byte past rsecFrmMax at loss 10, k 231 m 26");
    ml = mkMsg(b, c, 0, 0, 1, 0, 230 * shard);
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1, "taken: rsecFrmMax at loss 10, k 230");
    ml = mkMsg(b, c, 0, 0, 1, 0, 230 * shard + 1);
    check(rsecFrmEgrPut(&x, b, ml, 0) == -1 && !x.c.again, "refused: past rsecFrmMax under a tag in flight, not 2, again %u", x.c.again);
    ml = mkMsg(b, c, 0, 0, 2, 0, 230 * shard + 1);
    check(rsecFrmEgrPut(&x, b, ml, 0) == -1 && !x.c.full, "refused: past rsecFrmMax on a full table, not 0, full %u", x.c.full);
    for (rc = 1, i = 0; rsecFrmEgrGet(&x, 0, &g); ++i) {
      if (g[p] != 229 || g[p + 1] != 26)
        rc = 0;
      rsecFrmEgrSent(&x, 0);
    }
    check(rc && i == 256, "taken: k 230 m 26 on the wire, 256 shards, got %u", i);
    rsecFrmEgrFini(&x);
    setEgr(&x, c, 2);
    x.dgramMax = c->tagSize + 6;
    check(!rsecFrmEgrInit(&x), "Init refuses a datagram no shard fits");
    setEgr(&x, c, 0);
    check(!rsecFrmEgrInit(&x), "Init refuses a table of 0");
    setEgr(&x, c, 4097);
    check(!rsecFrmEgrInit(&x) && !x.opaque, "Init refuses a table of 4097");
    setEgr(&x, c, 4096);
    check(rsecFrmEgrInit(&x) == 1, "Init takes a table of 4096");
    rsecFrmEgrFini(&x);
    setEgr(&x, c, 2);
    x.realloc = 0;
    check(!rsecFrmEgrInit(&x), "Init refuses no realloc");
    setEgr(&x, c, 2);
    x.free = 0;
    check(!rsecFrmEgrInit(&x), "Init refuses no free");
    setEgr(&x, &Cfgs[0], 2);
    x.dtgHashSign = 0;
    check(!rsecFrmEgrInit(&x), "Init refuses a datagram hash with no sign");
    setIgr(&y, c, 2);
    y.realloc = 0;
    check(!rsecFrmIgrInit(&y), "IgrInit refuses no realloc");
    setIgr(&y, c, 2);
    y.free = 0;
    check(!rsecFrmIgrInit(&y), "IgrInit refuses no free");
    setIgr(&y, c, 0);
    check(!rsecFrmIgrInit(&y), "IgrInit refuses a table of 0");
    setIgr(&y, &Cfgs[0], 2);
    y.dtgHashVrfy = 0;
    check(!rsecFrmIgrInit(&y), "IgrInit refuses a datagram hash with no verify");
    setIgr(&y, c, 2);
    y.dgramMax = c->tagSize + 6;
    check(!rsecFrmIgrInit(&y), "IgrInit refuses a datagram no shard fits");
    /* a declared loss under 100: 100 refused, and 99 taken */
    setEgr(&x, c, 2);
    x.lossPct = 100;
    check(!rsecFrmEgrInit(&x) && !x.opaque, "Init refuses a lossPct of 100");
    rsecFrmEgrFini(&x);
    setEgr(&x, c, 2);
    x.lossPct = 99;
    check(rsecFrmEgrInit(&x) == 1, "Init takes a lossPct of 99");
    rsecFrmEgrFini(&x);
    setIgr(&y, c, 2);
    y.lossPct = 100;
    check(!rsecFrmIgrInit(&y) && !y.opaque, "IgrInit refuses a lossPct of 100");
    rsecFrmIgrFini(&y);
    setIgr(&y, c, 2);
    y.lossPct = 99;
    check(rsecFrmIgrInit(&y) == 1, "IgrInit takes a lossPct of 99");
    rsecFrmIgrFini(&y);
    /* under a parity rule the loss is unread */
    setIgr(&y, c, 2);
    y.lossPct = 100;
    y.parity = tagRule;
    check(rsecFrmIgrInit(&y) == 1, "IgrInit takes a lossPct of 100 under a rule");
    rsecFrmIgrFini(&y);
    /* the parity by hand, (k x loss + (100 - loss) / 2) / (100 - loss):
     *   k 1 loss 10   55 / 90 = 0
     *   k 4 loss 10   85 / 90 = 0, 0.44 rounded down
     *   k 5 loss 10   95 / 90 = 1, 0.56 rounded up
     *   k 28 loss 10  325 / 90 = 3
     *   k 4 loss 98   393 / 2 = 196
     *   k 1 loss 99   99 / 1 = 99
     *   k 256 loss 0  0
     * and 256 at a loss of 100 or more */
    check(rsecFrmParity(1, 10) == 0 && rsecFrmParity(4, 10) == 0 && rsecFrmParity(5, 10) == 1
       && rsecFrmParity(28, 10) == 3 && rsecFrmParity(4, 98) == 196 && rsecFrmParity(1, 99) == 99
       && rsecFrmParity(256, 0) == 0 && rsecFrmParity(1, 100) == 256 && rsecFrmParity(1, 101) == 256
       , "parity: by hand");

    /* a decode: k 4 m 2 at loss 30 ((4 x 30 + 35) / 70 = 2), data shards
     * 1 and 2 lost; pad 3.  The same loss at the ingresses that take
     * these shards below */
    setEgr(&x, c, 4);
    x.lossPct = 30;
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 4 * shard - 3);
    rsecFrmEgrPut(&x, b, ml, 0);
    now = 0;
    while (drainOne(&x, &now, &s));
    rsecFrmEgrFini(&x);
    check(s.n == 6, "decode: k 4 m 2, got %u datagrams", s.n);
    if (s.n == 6) {
      free(s.i[1].b);
      free(s.i[2].b);
      s.i[1] = s.i[3];
      s.i[2] = s.i[4];
      s.i[3] = s.i[5];
      s.n = 4;
    }
    setIgr(&y, c, 4);
    y.lossPct = 30;
    rsecFrmIgrInit(&y);
    for (i = 0; i < s.n; ++i) {
      rsecFrmIgrPut(&y, s.i[i].b, s.i[i].b + DLEN, s.i[i].l - DLEN);
      while ((m = rsecFrmIgrGet(&y, &l)))
        take(&d, m, l);
    }
    check(d.n == 1 && d.i[0].l == p + 1 + 4 * shard - 3 && !d.i[0].b[p]
       && !memcmp(d.i[0].b + p + 1, b + p + 4, 4 * shard - 3) && y.c.dcd == 1 && !y.c.shape
       , "decode: two data shards lost, delivered by decode, lost 0");
    rsecFrmIgrFini(&y);
    drop(&d);

    /* the caller is asked of a train not begun, never of one in flight,
     * which it carries to its end whatever it would say now; of one
     * delivered, a fragment at an index it holds is a new send's, asked
     * again */
    setIgr(&y, c, 4);
    y.lossPct = 30;
    TagYes = 1;
    TagAsked = 0;
    y.tagOk = refuseTag;
    rsecFrmIgrInit(&y);
    for (i = 0; i < s.n; ++i) {
      rsecFrmIgrPut(&y, s.i[i].b, s.i[i].b + DLEN, s.i[i].l - DLEN);
      while ((m = rsecFrmIgrGet(&y, &l)))
        take(&d, m, l);
    }
    check(d.n == 1 && TagAsked == 1 && !y.c.refused, "tagOk: asked once, of the first, the train carried to its end");
    rsecFrmIgrPut(&y, s.i[0].b, s.i[0].b + DLEN, s.i[0].l - DLEN);
    while ((m = rsecFrmIgrGet(&y, &l)))
      take(&d, m, l);
    check(TagAsked == 2 && y.c.refused == 1 && y.c.repeat == 1 && d.n == 1
       , "tagOk: a copy of the delivered train a new send, asked again (asked %u, repeat %u)", TagAsked, y.c.repeat);
    rsecFrmIgrFini(&y);
    drop(&d);

    /* the turns: two trains of four and a message of one, each to its
     * own address, all due at once, leave a fragment a message a turn,
     * the one a turn after the first trains' first, never after their
     * bytes */
    {
      static const unsigned char turns[][2] = {
        {0, 0}, {1, 0}, {2, 0}, {0, 1}, {1, 1}, {0, 2}, {1, 2}, {0, 3}, {1, 3}
      };
      struct list t;
      unsigned int j;

      memset(&t, 0, sizeof (t));
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 1, 0, 2, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 2, 0, 3, 0, 1);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      for (j = 0; j < t.n && j < sizeof (turns) / sizeof (turns[0]); ++j)
        if (t.i[j].b[DLEN - 1] - '0' != turns[j][0] || t.i[j].b[DLEN + c->tagSize + 2] != turns[j][1])
          break;
      check(t.n == sizeof (turns) / sizeof (turns[0]) && j == t.n
         , "turns: a fragment a message a turn, %u datagrams, the %uth out of turn", t.n, j);
      drop(&t);
      /* a message whose next shard is not yet due takes no turn: a train
       * of four at 100 us a shard and a message of one at 1000 us, both
       * Put at 0, leave the train's four, then the one at 1000 */
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 100, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 1, 0, 2, 1000, 1);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      for (j = 0; j < t.n && j < 4; ++j)
        if (t.i[j].b[DLEN - 1] != '0')
          break;
      check(t.n == 5 && j == 4 && t.i[4].b[DLEN - 1] == '1' && now == 1000
         , "turns: none before its shard is due, %u datagrams, the last at %lu", t.n, now);
      drop(&t);
      /* to one address, a third of a shard each but 2 a full one, two
       * thirds to a datagram: 1 2 3 4 leave 1 with 3 packed, then 2 led
       * by its turn, the one after the first's, then 4 */
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 2, 0, shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 3, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 4, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 3 && t.i[0].b[DLEN + 2] == 1 && t.i[1].b[DLEN + 2] == 2 && t.i[2].b[DLEN + 2] == 4
         , "turns: the turn after the first, not the packed, %u datagrams", t.n);
      drop(&t);
      /* and the pack from the turn: 1 a full shard leaves alone, its slot
       * free; 4 Put there, 2 leads and packs 3, after it, not 4 */
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 1, 0, shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 2, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 3, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      drainOne(&x, &now, &t);
      ml = mkMsg(b, c, 0, 0, 4, 0, shard / 3);
      rsecFrmEgrPut(&x, b, ml, now);
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 3 && t.i[0].b[DLEN + 2] == 1 && t.i[1].b[DLEN + 2] == 2 && t.i[2].b[DLEN + 2] == 4
         , "turns: a pack from the turn, %u datagrams", t.n);
      drop(&t);
      /* where a delay's four bytes reach a quarter of the clock (a long
       * of 32 bits): a shard due is held at the time of each Get and
       * each Put, however long it waits, never read as ahead.  Four
       * messages of a quarter's delay, each to its own address, Put at
       * 0, leave a quarter apart, the last at 4Q, past half the clock
       * from its due Q */
      if (~0UL / 4 <= 0xffffffffUL) {
        const unsigned char *g;
        unsigned long q;
        unsigned long dq;

        q = ~0UL / 4;
        setEgr(&x, c, 4);
        rsecFrmEgrInit(&x);
        for (j = 0; j < 4; ++j) {
          ml = mkMsg(b, c, 0, 0, 1 + j, q, 1);
          b[DLEN - 1] = '0' + j;
          rsecFrmEgrPut(&x, b, ml, 0);
        }
        now = 0;
        while (drainOne(&x, &now, &t));
        rsecFrmEgrFini(&x);
        for (j = 0; j < t.n && j < 4; ++j)
          if (t.i[j].b[DLEN - 1] != '0' + j)
            break;
        check(t.n == 4 && j == 4 && now == 4 * q
           , "turns: due held at each Get, %u datagrams, the %uth out of turn, the last at %luQ", t.n, j, now / q);
        drop(&t);
        /* and at a Put: 0 of no delay leaves at 0, 1 at Q, Sent 10 us
         * later; 2, due since Q, waits only on the pace, to 2Q + 10,
         * past a Put at 2Q + 9 of 3 at a quarter's delay */
        setEgr(&x, c, 4);
        rsecFrmEgrInit(&x);
        for (j = 0; j < 3; ++j) {
          ml = mkMsg(b, c, 0, 0, 1 + j, j ? q : 0, 1);
          b[DLEN - 1] = '0' + j;
          rsecFrmEgrPut(&x, b, ml, 0);
        }
        if (rsecFrmEgrGet(&x, 0, &g))
          rsecFrmEgrSent(&x, 0);
        if (rsecFrmEgrGet(&x, q, &g))
          rsecFrmEgrSent(&x, q + 10);
        ml = mkMsg(b, c, 0, 0, 4, q, 1);
        b[DLEN - 1] = '3';
        rsecFrmEgrPut(&x, b, ml, 2 * q + 9);
        dq = 0;
        if (rsecFrmEgrDue(&x, &dq) && rsecFrmEgrGet(&x, dq, &g))
          rsecFrmEgrSent(&x, dq);
        else
          g = 0;
        check(dq == 2 * q + 10 && g && g[DLEN - 1] == '2'
           , "turns: due held at a Put, the next at Q + %lu", dq - q);
        rsecFrmEgrFini(&x);
      }
    }

    /* one answer a train: k 4 m 0, whatever order its fragments come in */
    {
      struct list t;
      struct list u;
      struct list v;
      struct list w;
      struct list o;

      memset(&t, 0, sizeof (t));
      memset(&u, 0, sizeof (u));
      memset(&o, 0, sizeof (o));
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 7, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 8, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 10, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 12, "one answer: three trains of four, got %u datagrams", t.n);
      /* the turns interleave the trains, one fragment a message a turn:
       * back in Put order, by the tag's sequence */
      for (i = 1; i < t.n; ++i) {
        struct item it;
        unsigned int j;

        it = t.i[i];
        for (j = i; j && t.i[j - 1].b[DLEN + 2] > it.b[DLEN + 2]; --j)
          t.i[j] = t.i[j - 1];
        t.i[j] = it;
      }
      memset(&v, 0, sizeof (v));
      for (i = 0; i < 4; ++i) {
        take(&u, t.i[4 + i].b, t.i[4 + i].l);
        take(&v, t.i[8 + i].b, t.i[8 + i].l);
      }
      t.n = 4;
      /* under u's tag, a train of two: another geometry */
      memset(&w, 0, sizeof (w));
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 8, 0, 2 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &w));
      rsecFrmEgrFini(&x);
      check(w.n == 2, "one answer: u's tag, a train of two, got %u datagrams", w.n);
      /* refused at a later fragment: fragment 0 is not asked */
      setIgr(&y, c, 4);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t.i[1].b, t.i[1].b + DLEN, t.i[1].l - DLEN);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      rsecFrmIgrPut(&y, t.i[2].b, t.i[2].b + DLEN, t.i[2].l - DLEN);
      rsecFrmIgrPut(&y, t.i[3].b, t.i[3].b + DLEN, t.i[3].l - DLEN);
      check(TagAsked == 1 && y.c.refused == 4 && y.c.refusedMsg == 1 && !y.c.msg && !rsecFrmIgrGet(&y, &l)
         , "one answer: refused at a later fragment, fragment 0 not asked (asked %u, refused %u)", TagAsked, y.c.refused);
      /* the mark spent at k + m: the next train is asked anew */
      for (i = 0; i < 4; ++i) {
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 2 && y.c.msg == 1 && d.n == 1, "one answer: a spent mark, the next train asked and taken");
      rsecFrmIgrFini(&y);
      drop(&d);
      /* refused at fragment 0 in order: the rest are not asked, though the
       * caller would take them now */
      setIgr(&y, c, 4);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      for (i = 0; i < 4; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      check(TagAsked == 1 && y.c.refused == 4 && y.c.refusedMsg == 1 && !y.c.msg && !rsecFrmIgrGet(&y, &l)
         , "one answer: refused at fragment 0, the rest not asked (asked %u)", TagAsked);
      rsecFrmIgrFini(&y);
      /* a repeat ends a mark: its fragment is a new send's, asked again,
       * and taken here (the caller says yes the second time) */
      setIgr(&y, c, 4);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t.i[1].b, t.i[1].b + DLEN, t.i[1].l - DLEN);
      rsecFrmIgrPut(&y, t.i[1].b, t.i[1].b + DLEN, t.i[1].l - DLEN);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      rsecFrmIgrPut(&y, t.i[2].b, t.i[2].b + DLEN, t.i[2].l - DLEN);
      rsecFrmIgrPut(&y, t.i[3].b, t.i[3].b + DLEN, t.i[3].l - DLEN);
      check(TagAsked == 2 && y.c.refused == 1 && y.c.repeat == 1 && y.c.msg == 1
         , "one answer: a repeat at the mark ends it, asked again (asked %u, repeat %u, msg %u)", TagAsked, y.c.repeat,
           y.c.msg);
      while ((m = rsecFrmIgrGet(&y, &l)))
        free(m);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      check(TagAsked == 3, "one answer: k + m distinct, the train spent");
      rsecFrmIgrFini(&y);
      /* a train of one fragment leaves no mark: its answer is had */
      setIgr(&y, c, 4);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      train(&o, c, b, 0, 0, 9, 0, 10);
      check(o.n == 1, "one answer: a train of one fragment, got %u datagrams", o.n);
      rsecFrmIgrPut(&y, o.i[0].b, o.i[0].b + DLEN, o.i[0].l - DLEN);
      rsecFrmIgrPut(&y, o.i[0].b, o.i[0].b + DLEN, o.i[0].l - DLEN);
      check(TagAsked == 2 && y.c.refusedMsg == 1 && y.c.msg == 1 && !y.c.unmarked
         , "one answer: a train of one fragment leaves no mark");
      if ((m = rsecFrmIgrGet(&y, &l)))
        free(m);
      rsecFrmIgrFini(&y);
      /* and wants none: on a table full of a train in flight, nothing unmarked */
      setIgr(&y, c, 1);
      TagAsked = 0;
      TagNo = 0;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      TagNo = 2;
      rsecFrmIgrPut(&y, o.i[0].b, o.i[0].b + DLEN, o.i[0].l - DLEN);
      check(TagAsked == 2 && y.c.refusedMsg == 1 && !y.c.unmarked && !y.c.evict
         , "one answer: a train of one fragment wants no mark, on a full table none unmarked");
      rsecFrmIgrFini(&y);
      /* a mark takes no room from a train in flight */
      setIgr(&y, c, 1);
      TagAsked = 0;
      TagNo = 0;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      TagNo = 2;
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      for (i = 1; i < 4; ++i) {
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 2 && y.c.unmarked == 1 && y.c.msg == 1 && !y.c.evict && d.n == 1
         , "one answer: no room but a train in flight's, the refusal unmarked and the train delivered");
      rsecFrmIgrFini(&y);
      drop(&d);
      /* a train delivered whole holds no room: a mark has it */
      setIgr(&y, c, 1);
      TagAsked = 0;
      TagNo = 0;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      for (i = 0; i < 4; ++i) {
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      TagNo = 2;
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      rsecFrmIgrPut(&y, u.i[0].b, u.i[0].b + DLEN, u.i[0].l - DLEN);
      check(d.n == 1 && TagAsked == 2 && !y.c.unmarked && y.c.refused == 2 && !y.c.evict
         , "one answer: a mark where a whole train stood, the next fragment refused unasked (asked %u, unmarked %u)", TagAsked, y.c.unmarked);
      rsecFrmIgrFini(&y);
      drop(&d);
      /* and a mark is the first room a train takes, no loss */
      setIgr(&y, c, 1);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      for (i = 0; i < 4; ++i) {
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 2 && y.c.unmarked == 1 && y.c.msg == 1 && !y.c.evict && d.n == 1
         , "one answer: a mark gives its room to a train, no loss, the refusal it held unmarked (%u)", y.c.unmarked);
      rsecFrmIgrFini(&y);
      drop(&d);
      /* a mark fed whole holds no room: u marked first, then t
       * refused to its end, then v taken on the full table */
      setIgr(&y, c, 2);
      TagAsked = 0;
      TagNo = 2;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      for (i = 0; i < 4; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      rsecFrmIgrPut(&y, v.i[0].b, v.i[0].b + DLEN, v.i[0].l - DLEN);
      rsecFrmIgrPut(&y, u.i[0].b, u.i[0].b + DLEN, u.i[0].l - DLEN);
      check(TagAsked == 3 && !y.c.unmarked && y.c.refused == 6 && !y.c.evict
         , "one answer: a mark fed whole gone, the live one kept (asked %u, unmarked %u)", TagAsked, y.c.unmarked);
      rsecFrmIgrFini(&y);
      /* and for a mark: v refused there too */
      setIgr(&y, c, 2);
      TagAsked = 0;
      TagNo = 3;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      for (i = 0; i < 4; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      rsecFrmIgrPut(&y, v.i[0].b, v.i[0].b + DLEN, v.i[0].l - DLEN);
      rsecFrmIgrPut(&y, u.i[0].b, u.i[0].b + DLEN, u.i[0].l - DLEN);
      rsecFrmIgrPut(&y, v.i[1].b, v.i[1].b + DLEN, v.i[1].l - DLEN);
      check(TagAsked == 3 && !y.c.unmarked && y.c.refused == 8 && y.c.refusedMsg == 3
         , "one answer: a mark fed whole gone, a refusal marked, the live one kept (asked %u, unmarked %u)", TagAsked, y.c.unmarked);
      rsecFrmIgrFini(&y);
      /* a refused train sent again costs one ask a send: its first
       * fragment at an index the mark holds ends it and is asked, the
       * rest of that send refused unasked by the new mark */
      setIgr(&y, c, 2);
      TagAsked = 0;
      TagNo = 100;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      for (i = 1; i < 3; ++i)
        rsecFrmIgrPut(&y, u.i[i].b, u.i[i].b + DLEN, u.i[i].l - DLEN);
      check(TagAsked == 1 && y.c.refused == 2, "one answer: a refused train asked once (asked %u)", TagAsked);
      for (i = 0; i < 4; ++i)
        rsecFrmIgrPut(&y, u.i[i].b, u.i[i].b + DLEN, u.i[i].l - DLEN);
      check(TagAsked == 2 && y.c.refused == 6 && y.c.repeat == 1 && y.c.refusedMsg == 2
         , "one answer: a refused train sent again asked once more, at its first repeat (asked %u, repeat %u)", TagAsked,
           y.c.repeat);
      rsecFrmIgrFini(&y);
      /* a mark evicted by another geometry under its tag: unmarked */
      setIgr(&y, c, 4);
      TagAsked = 0;
      TagNo = 1;
      y.tagOk = laterTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, u.i[1].b, u.i[1].b + DLEN, u.i[1].l - DLEN);
      for (i = 0; i < 2; ++i) {
        rsecFrmIgrPut(&y, w.i[i].b, w.i[i].b + DLEN, w.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 2 && y.c.unmarked == 1 && y.c.msg == 1 && d.n == 1 && !y.c.evict
         , "one answer: a mark given up to another geometry, unmarked (%u)", y.c.unmarked);
      rsecFrmIgrFini(&y);
      drop(&d);
      drop(&t);
      drop(&u);
      drop(&v);
      drop(&w);
      drop(&o);
    }

    /* a delivered train's copies count nothing toward its end: k 1 m 1
     * at loss 40 ((40 + 30) / 60 = 1), delivered from fragment 0, that
     * fragment copied, a new send's, asked and delivered again, then
     * fragment 1 that train's straggler, not a third delivery */
    {
      struct list t;

      memset(&t, 0, sizeof (t));
      setEgr(&x, c, 4);
      x.lossPct = 40;
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 11, 0, 10);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 2, "straggler: a train of one and one, got %u datagrams", t.n);
      setIgr(&y, c, 4);
      y.lossPct = 40;
      TagAsked = 0;
      TagYes = 8;
      y.tagOk = refuseTag;
      rsecFrmIgrInit(&y);
      for (i = 0; t.n == 2 && i < 3; ++i) {
        rsecFrmIgrPut(&y, t.i[i / 2].b, t.i[i / 2].b + DLEN, t.i[i / 2].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 2 && y.c.msg == 2 && d.n == 2 && y.c.late == 1 && y.c.repeat == 1
         , "straggler: a copy is a new send, delivered again, then a straggler eaten (asked %u, msg %u)", TagAsked,
           y.c.msg);
      rsecFrmIgrFini(&y);
      drop(&d);
      drop(&t);
    }

    /* a mark is charged to no sender: under tagOwner, sender 5's train
     * refused to its end and refused again (its spent mark freed), that
     * mark given up to sender 6's, so sender 5 holds its two trains in
     * flight, the most, and a new train evicts one of them, not sender
     * 3's, which is then delivered */
    {
      struct list t;

      memset(&t, 0, sizeof (t));
      setEgr(&x, c, 8);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 5, 20, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 5, 21, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 5, 22, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 3, 23, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 6, 24, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 4, 25, 0, 4 * shard);
      rsecFrmEgrPut(&x, b, ml, 0);
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 24, "owner: six trains of four, got %u datagrams", t.n);
      /* the turns interleave the trains, one fragment a message a turn:
       * back in Put order, by the tag's sequence */
      for (i = 1; i < t.n; ++i) {
        struct item it;
        unsigned int j;

        it = t.i[i];
        for (j = i; j && t.i[j - 1].b[DLEN + 2] > it.b[DLEN + 2]; --j)
          t.i[j] = t.i[j - 1];
        t.i[j] = it;
      }
      setIgr(&y, c, 4);
      y.tagOwner = 1;
      TagAsked = 0;
      TagSeq = 20;
      y.tagOk = seqTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t.i[4].b, t.i[4].b + DLEN, t.i[4].l - DLEN);
      rsecFrmIgrPut(&y, t.i[8].b, t.i[8].b + DLEN, t.i[8].l - DLEN);
      rsecFrmIgrPut(&y, t.i[12].b, t.i[12].b + DLEN, t.i[12].l - DLEN);
      for (i = 0; i < 4; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
      TagSeq = 0;
      rsecFrmIgrPut(&y, t.i[16].b, t.i[16].b + DLEN, t.i[16].l - DLEN);
      rsecFrmIgrPut(&y, t.i[20].b, t.i[20].b + DLEN, t.i[20].l - DLEN);
      while ((m = rsecFrmIgrGet(&y, &l)))
        take(&d, m, l);
      for (i = 13; i < 16; ++i) {
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
        while ((m = rsecFrmIgrGet(&y, &l)))
          take(&d, m, l);
      }
      check(TagAsked == 7 && y.c.refusedMsg == 2 && y.c.unmarked == 1 && y.c.evict == 1 && y.c.msg == 1 && d.n == 2
         , "owner: a mark charged to no sender, the most-holding sender's train evicted (evict %u, msg %u)", y.c.evict, y.c.msg);
      rsecFrmIgrFini(&y);
      drop(&d);
      drop(&t);
    }

    /* nor held once given up: a table of 3 under tagOwner, sender 0's
     * train M refused (a mark), then A of sender 1, B of sender 0 and C
     * of sender 1, one shard each of k 3; C gives up M's mark, and
     * sender 0's new tag D evicts A, sender 1 holding the most */
    {
      struct list t;
      unsigned int sn;

      memset(&t, 0, sizeof (t));
      setEgr(&x, c, 8);
      rsecFrmEgrInit(&x);
      for (sn = 0; sn < 5; ++sn) {
        ml = mkMsg(b, c, 0, sn & 1, 40 + sn, 0, 3 * shard);
        rsecFrmEgrPut(&x, b, ml, 0);
      }
      now = 0;
      while (drainOne(&x, &now, &t));
      rsecFrmEgrFini(&x);
      check(t.n == 15, "owner: five trains of three, got %u datagrams", t.n);
      /* the turns interleave the trains, one fragment a message a turn:
       * back in Put order, by the tag's sequence */
      for (i = 1; i < t.n; ++i) {
        struct item it;
        unsigned int j;

        it = t.i[i];
        for (j = i; j && t.i[j - 1].b[DLEN + 2] > it.b[DLEN + 2]; --j)
          t.i[j] = t.i[j - 1];
        t.i[j] = it;
      }
      setIgr(&y, c, 3);
      y.tagOwner = 1;
      TagAsked = 0;
      TagSeq = 40;
      y.tagOk = seqTag;
      rsecFrmIgrInit(&y);
      for (sn = 0; sn < 5; ++sn)
        rsecFrmIgrPut(&y, t.i[3 * sn].b, t.i[3 * sn].b + DLEN, t.i[3 * sn].l - DLEN);
      TagSeq = 0;
      m = rsecFrmIgrGet(&y, &l);
      check(m && l == p + 1 && m[p] == 1 && m[DLEN + 2] == 41 && !rsecFrmIgrGet(&y, &l) && y.c.unmarked == 1 && y.c.evict == 1
         , "owner: a mark given up holds nothing, D evicts A (41), got %u", m ? m[DLEN + 2] : 0);
      if (m)
        free(m);
      rsecFrmIgrFini(&y);
      drop(&t);
    }

    /* a loss: a table of 1 at the decode's loss, two of its four data
     * shards, then another tag, k 1 m 0 there ((30 + 35) / 70 = 0); the
     * notice [Dst][tag][received], the evicted entry's address and its
     * whole tag, [sender 0][seq 0 1][0], and no payload */
    setIgr(&y, c, 1);
    y.lossPct = 30;
    rsecFrmIgrInit(&y);
    rsecFrmIgrPut(&y, s.i[0].b, s.i[0].b + DLEN, s.i[0].l - DLEN);
    check(!rsecFrmIgrGet(&y, &l), "loss: one shard, nothing yet");
    rsecFrmIgrPut(&y, s.i[1].b, s.i[1].b + DLEN, s.i[1].l - DLEN);
    drop(&s);
    setEgr(&x, c, 4);
    x.lossPct = 30;
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 2, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    now = 0;
    drainOne(&x, &now, &s);
    rsecFrmEgrFini(&x);
    check(rsecFrmIgrPut(&y, s.i[0].b, s.i[0].b + DLEN, s.i[0].l - DLEN) == 1, "loss: Put");
    {
      unsigned char *m1;
      unsigned int l1;

      m1 = rsecFrmIgrGet(&y, &l1);
      check(!rsecFrmIgrPut(&y, s.i[0].b, s.i[0].b + DLEN, s.i[0].l - DLEN), "loss: Put refused with one left to Get");
      m = rsecFrmIgrGet(&y, &l);
      check(m1 && l1 == p + 1 && !memcmp(m1, Dsts[0], DLEN) && c->tagSize == 4
         && !m1[DLEN] && !m1[DLEN + 1] && m1[DLEN + 2] == 1 && !m1[DLEN + 3]
         && m1[p] == 2 && y.c.evict == 1
         , "loss: the evicted entry first, its address and tag, the two fragments it held");
      check(m && l == p + 1 + 10 && !m[p] && m[DLEN + 2] == 2 && !rsecFrmIgrGet(&y, &l)
         , "loss: then the new tag's message");
      free(m1);
      free(m);
    }
    rsecFrmIgrFini(&y);
    drop(&s);

    /* the least recently fed evicted: a table of 2, A and B of k 3 one
     * shard each, then A fed again; a new tag C evicts B, not A, and
     * delivers.  A padding mismatch: E of k 2, shard 497, pad 1, one
     * shard, then a shard of E' under its tag, one byte longer -- the
     * same k and shard, pad 0 -- evicts E and assembles E'.
     * A duplicate: F of k 2, its first shard twice, one delivery */
    {
      static const struct {
        unsigned int seq;
        unsigned int len;
      } ms[] = {{1, 0}, {2, 0}, {3, 10}, {5, 1}, {5, 2}, {7, 0}};
      struct list sm[sizeof (ms) / sizeof (ms[0])];
      unsigned char *pe;
      unsigned char *m1;
      unsigned char *m2;
      unsigned int l1;

      if (!(pe = malloc(2 * shard))) {
        fprintf(stderr, "out of memory at line %d\n", __LINE__);
        exit(2);
      }
      for (i = 0; i < sizeof (ms) / sizeof (ms[0]); ++i) {
        unsigned int len;

        len = ms[i].len == 1 ? 2 * shard - 3 : ms[i].len == 2 ? 2 * shard - 2 : ms[i].len ? ms[i].len
            : ms[i].seq == 7 ? 2 * shard : 3 * shard;
        memset(&sm[i], 0, sizeof (sm[i]));
        setEgr(&x, c, 4);
        rsecFrmEgrInit(&x);
        ml = mkMsg(b, c, 0, 0, ms[i].seq, 0, len);
        if (ms[i].len == 2)
          memcpy(pe, b + p + 4, len);
        rsecFrmEgrPut(&x, b, ml, 0);
        now = 0;
        while (drainOne(&x, &now, &sm[i]));
        rsecFrmEgrFini(&x);
      }
      setIgr(&y, c, 2);
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, sm[0].i[0].b, sm[0].i[0].b + DLEN, sm[0].i[0].l - DLEN);
      rsecFrmIgrPut(&y, sm[1].i[0].b, sm[1].i[0].b + DLEN, sm[1].i[0].l - DLEN);
      rsecFrmIgrPut(&y, sm[0].i[1].b, sm[0].i[1].b + DLEN, sm[0].i[1].l - DLEN);
      check(!rsecFrmIgrGet(&y, &l), "lru: three shards, nothing yet");
      rsecFrmIgrPut(&y, sm[2].i[0].b, sm[2].i[0].b + DLEN, sm[2].i[0].l - DLEN);
      m1 = rsecFrmIgrGet(&y, &l1);
      m2 = rsecFrmIgrGet(&y, &l);
      check(m1 && l1 == p + 1 && m1[DLEN + 2] == 2 && m1[p] == 1 && y.c.evict == 1
         , "lru: B evicted, the least recently fed, the one fragment it held");
      check(m2 && l == p + 1 + 10 && !m2[p] && m2[DLEN + 2] == 3, "lru: then C delivered");
      free(m1);
      free(m2);
      rsecFrmIgrFini(&y);
      /* the sender holding the most: a table of 3 under tagOwner, A of
       * sender 0 and B and C of sender 1, one shard each of k 3; sender
       * 1's new tags D and E evict B and C, its own, never A, the least
       * recently fed, and A then delivers */
      {
        struct list so[5];
        unsigned int ev[2];
        unsigned int ne;

        for (i = 0; i < 5; ++i) {
          memset(&so[i], 0, sizeof (so[i]));
          setEgr(&x, c, 4);
          rsecFrmEgrInit(&x);
          ml = mkMsg(b, c, 0, i ? 1 : 0, 11 + i, 0, 3 * shard);
          rsecFrmEgrPut(&x, b, ml, 0);
          now = 0;
          while (drainOne(&x, &now, &so[i]));
          rsecFrmEgrFini(&x);
        }
        setIgr(&y, c, 3);
        y.tagOwner = 1;
        rsecFrmIgrInit(&y);
        ne = ev[0] = ev[1] = 0;
        for (i = 0; i < 5; ++i) {
          rsecFrmIgrPut(&y, so[i].i[0].b, so[i].i[0].b + DLEN, so[i].i[0].l - DLEN);
          while ((m1 = rsecFrmIgrGet(&y, &l1))) {
            if (ne < 2 && l1 == p + 1 && m1[p])
              ev[ne] = m1[DLEN + 2];
            ++ne;
            free(m1);
          }
        }
        check(ne == 2 && ev[0] == 12 && ev[1] == 13 && y.c.evict == 2
           , "owner: sender 1's new tags evict its own, B then C");
        rsecFrmIgrPut(&y, so[0].i[1].b, so[0].i[1].b + DLEN, so[0].i[1].l - DLEN);
        rsecFrmIgrPut(&y, so[0].i[2].b, so[0].i[2].b + DLEN, so[0].i[2].l - DLEN);
        m1 = rsecFrmIgrGet(&y, &l1);
        check(m1 && l1 == p + 1 + 3 * shard && !m1[p] && m1[DLEN + 2] == 11 && !rsecFrmIgrGet(&y, &l)
           , "owner: then A, sender 0's, delivered");
        free(m1);
        rsecFrmIgrFini(&y);
        /* a delivered entry before one in flight: a table of 3 under
         * tagOwner, all sender 1's: A of k 3 one shard, fed first, then
         * B and C of k 1, delivered; a new tag D evicts B, no loss, and
         * A's last two shards then deliver A */
        {
          struct list sd[4];

          for (i = 0; i < 4; ++i) {
            memset(&sd[i], 0, sizeof (sd[i]));
            setEgr(&x, c, 4);
            rsecFrmEgrInit(&x);
            ml = mkMsg(b, c, 0, 1, 21 + i, 0, i ? 10 : 3 * shard);
            rsecFrmEgrPut(&x, b, ml, 0);
            now = 0;
            while (drainOne(&x, &now, &sd[i]));
            rsecFrmEgrFini(&x);
          }
          setIgr(&y, c, 3);
          y.tagOwner = 1;
          rsecFrmIgrInit(&y);
          ne = 0;
          for (i = 0; i < 4; ++i) {
            rsecFrmIgrPut(&y, sd[i].i[0].b, sd[i].i[0].b + DLEN, sd[i].i[0].l - DLEN);
            while ((m1 = rsecFrmIgrGet(&y, &l1))) {
              ++ne;
              free(m1);
            }
          }
          check(ne == 3 && !y.c.evict, "delivered first: B, C and D delivered, nothing lost");
          rsecFrmIgrPut(&y, sd[0].i[1].b, sd[0].i[1].b + DLEN, sd[0].i[1].l - DLEN);
          rsecFrmIgrPut(&y, sd[0].i[2].b, sd[0].i[2].b + DLEN, sd[0].i[2].l - DLEN);
          m1 = rsecFrmIgrGet(&y, &l1);
          check(m1 && l1 == p + 1 + 3 * shard && !m1[p] && m1[DLEN + 2] == 21 && !rsecFrmIgrGet(&y, &l)
             , "delivered first: then A, in flight, delivered");
          free(m1);
          for (i = 0; i < 4; ++i)
            drop(&sd[i]);
        }
        rsecFrmIgrFini(&y);
        for (i = 0; i < 5; ++i)
          drop(&so[i]);
      }
      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, sm[3].i[0].b, sm[3].i[0].b + DLEN, sm[3].i[0].l - DLEN);
      rsecFrmIgrPut(&y, sm[4].i[0].b, sm[4].i[0].b + DLEN, sm[4].i[0].l - DLEN);
      m1 = rsecFrmIgrGet(&y, &l1);
      check(m1 && l1 == p + 1 && m1[DLEN + 2] == 5 && m1[p] == 1 && !rsecFrmIgrGet(&y, &l)
         , "mismatch: a pad of 0 under E's tag evicts E, the one fragment it held");
      free(m1);
      rsecFrmIgrPut(&y, sm[4].i[1].b, sm[4].i[1].b + DLEN, sm[4].i[1].l - DLEN);
      m1 = rsecFrmIgrGet(&y, &l1);
      check(m1 && l1 == p + 1 + 2 * shard - 2 && !m1[p] && !memcmp(m1 + p + 1, pe, 2 * shard - 2)
         , "mismatch: E' assembled, its own length");
      free(m1);
      rsecFrmIgrFini(&y);
      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, sm[5].i[0].b, sm[5].i[0].b + DLEN, sm[5].i[0].l - DLEN);
      rsecFrmIgrPut(&y, sm[5].i[0].b, sm[5].i[0].b + DLEN, sm[5].i[0].l - DLEN);
      rsecFrmIgrPut(&y, sm[5].i[1].b, sm[5].i[1].b + DLEN, sm[5].i[1].l - DLEN);
      m1 = rsecFrmIgrGet(&y, &l1);
      check(m1 && !rsecFrmIgrGet(&y, &l) && y.c.dup == 1 && y.c.msg == 1, "dup: a shard twice, one delivery, dup 1");
      free(m1);
      rsecFrmIgrFini(&y);
      for (i = 0; i < sizeof (ms) / sizeof (ms[0]); ++i)
        drop(&sm[i]);
      free(pe);
    }

    /*
     * Hostile fragments under the keyless tiers, each in a buffer of
     * exactly its length: a shard index at k + m; k + m past 256; a
     * padding past k x shard ahead of a good fragment in one datagram;
     * a 2-byte VLQ cut at the end.  None is taken, and the good one and
     * a good shard after them deliver once.  A fragment whose m is not
     * its k's parity at the ingress's loss, an egress's at another, is
     * refused and its tag's entry kept.  Under the gate, a datagram
     * short of a fragment is dropped uncounted.
     */
    {
      unsigned char *h;
      unsigned char *m1;
      unsigned int hl;
      unsigned int l1;

      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      /* [tag 4][k-1][m][si][pad][vlq][data] */
      hl = 4 + 5 + 64;
      if (!(h = malloc(2 * hl))) {
        fprintf(stderr, "out of memory at line %d\n", __LINE__);
        exit(2);
      }
      memset(h, 0, 2 * hl);
      h[0] = 0; h[2] = 20;                  /* tag: sender 0, seq 20 */
      h[4] = 0; h[5] = 0; h[6] = 1; h[7] = 0; h[8] = 64;   /* k 1, m 0, si 1 */
      rsecFrmIgrPut(&y, Dsts[0], h, hl);
      check(!rsecFrmIgrGet(&y, &l1) && y.c.frg == 1 && !y.c.msg, "hostile: a shard index at k + m, not taken");
      h[4] = 200; h[5] = 100; h[6] = 0;     /* k 201, m 100 */
      rsecFrmIgrPut(&y, Dsts[0], h, hl);
      check(!rsecFrmIgrGet(&y, &l1) && y.c.frg == 2 && !y.c.msg, "hostile: k + m past 256, not taken");
      {
        struct rsecFrmIgr y1;
        unsigned char *g1;

        /* nor kept: in a table of 1, the next good message evicts
         * nothing */
        setIgr(&y1, c, 1);
        rsecFrmIgrInit(&y1);
        rsecFrmIgrPut(&y1, Dsts[0], h, hl);
        if (!(g1 = malloc(hl))) {
          fprintf(stderr, "out of memory at line %d\n", __LINE__);
          exit(2);
        }
        memset(g1, 0, hl);
        g1[2] = 23;
        g1[8] = 64;
        rsecFrmIgrPut(&y1, Dsts[0], g1, hl);
        m1 = rsecFrmIgrGet(&y1, &l1);
        check(m1 && l1 == p + 1 + 64 && !rsecFrmIgrGet(&y1, &l) && !y1.c.evict && y1.c.msg == 1
           , "hostile: k + m past 256 held nowhere, the next message evicts nothing");
        free(m1);
        free(g1);
        rsecFrmIgrFini(&y1);
      }
      h[4] = 0; h[5] = 0; h[6] = 0; h[7] = 65;   /* pad 65 > 1 x 64, then a good fragment */
      memcpy(h + hl, h, hl);
      h[hl + 2] = 21;
      h[hl + 7] = 0;
      h[hl + 9] = 'g';
      rsecFrmIgrPut(&y, Dsts[0], h, 2 * hl);
      m1 = rsecFrmIgrGet(&y, &l1);
      check(m1 && l1 == p + 1 + 64 && m1[DLEN + 2] == 21 && m1[p + 1] == 'g' && !rsecFrmIgrGet(&y, &l)
         && y.c.frg == 4 && y.c.msg == 1, "hostile: a padding past k x shard skipped, the good fragment behind it taken");
      free(m1);
      free(h);
      if (!(h = malloc(4 + 5))) {
        fprintf(stderr, "out of memory at line %d\n", __LINE__);
        exit(2);
      }
      memset(h, 0, 4 + 5);
      h[2] = 22;
      h[8] = 0x81;                          /* a 2-byte VLQ, its second byte past the end */
      rsecFrmIgrPut(&y, Dsts[0], h, 4 + 5);
      check(!rsecFrmIgrGet(&y, &l1) && y.c.frg == 5 && y.c.msg == 1, "hostile: a VLQ cut at the end, not taken");
      free(h);
      rsecFrmIgrFini(&y);
      /* the parity is the loss's: G k 2 m 0 at loss 0, and G' under its
       * tag from an egress at loss 50, k 2 m 2 ((2 x 50 + 25) / 50 = 2).
       * At an ingress of loss 0, G' refused, a parity shard and a data
       * shard, each in shape, and G, its entry kept, delivered by its
       * second shard; at an ingress of loss 50 G refused and G' taken */
      {
        struct list sg;
        struct list sg2;

        memset(&sg, 0, sizeof (sg));
        memset(&sg2, 0, sizeof (sg2));
        setEgr(&x, c, 4);
        rsecFrmEgrInit(&x);
        ml = mkMsg(b, c, 0, 0, 30, 0, 2 * shard);
        rsecFrmEgrPut(&x, b, ml, 0);
        now = 0;
        while (drainOne(&x, &now, &sg));
        rsecFrmEgrFini(&x);
        setEgr(&x, c, 4);
        x.lossPct = 50;
        rsecFrmEgrInit(&x);
        ml = mkMsg(b, c, 0, 0, 30, 0, 2 * shard);
        rsecFrmEgrPut(&x, b, ml, 0);
        now = 0;
        while (drainOne(&x, &now, &sg2));
        rsecFrmEgrFini(&x);
        check(sg.n == 2 && sg.i[0].b[p + 1] == 0 && sg2.n == 4 && sg2.i[0].b[p + 1] == 2
           , "parity: G k 2 m 0 at loss 0, G' k 2 m 2 at loss 50, got %u and %u datagrams", sg.n, sg2.n);
        if (sg.n != 2 || sg2.n != 4)
          goto sgDone;
        setIgr(&y, c, 4);
        rsecFrmIgrInit(&y);
        rsecFrmIgrPut(&y, sg.i[0].b, sg.i[0].b + DLEN, sg.i[0].l - DLEN);
        rsecFrmIgrPut(&y, sg2.i[2].b, sg2.i[2].b + DLEN, sg2.i[2].l - DLEN);
        rsecFrmIgrPut(&y, sg2.i[0].b, sg2.i[0].b + DLEN, sg2.i[0].l - DLEN);
        check(!rsecFrmIgrGet(&y, &l1) && y.c.shape == 2 && !y.c.evict && !y.c.msg && !y.c.dup
           , "parity: at loss 0 G' (m 2) refused, shape %u evict %u, nothing delivered", y.c.shape, y.c.evict);
        rsecFrmIgrPut(&y, sg.i[1].b, sg.i[1].b + DLEN, sg.i[1].l - DLEN);
        m1 = rsecFrmIgrGet(&y, &l1);
        check(m1 && l1 == p + 1 + 2 * shard && !m1[p] && y.c.msg == 1 && !y.c.evict && !rsecFrmIgrGet(&y, &l)
           , "parity: at loss 0 G's entry kept, G delivered by its second shard");
        free(m1);
        rsecFrmIgrFini(&y);
        setIgr(&y, c, 4);
        y.lossPct = 50;
        rsecFrmIgrInit(&y);
        rsecFrmIgrPut(&y, sg.i[0].b, sg.i[0].b + DLEN, sg.i[0].l - DLEN);
        rsecFrmIgrPut(&y, sg.i[1].b, sg.i[1].b + DLEN, sg.i[1].l - DLEN);
        check(!rsecFrmIgrGet(&y, &l1) && y.c.shape == 2 && !y.c.msg
           , "parity: at loss 50 G (m 0) refused, shape %u", y.c.shape);
        rsecFrmIgrPut(&y, sg2.i[0].b, sg2.i[0].b + DLEN, sg2.i[0].l - DLEN);
        rsecFrmIgrPut(&y, sg2.i[3].b, sg2.i[3].b + DLEN, sg2.i[3].l - DLEN);
        m1 = rsecFrmIgrGet(&y, &l1);
        check(m1 && l1 == p + 1 + 2 * shard && !m1[p] && y.c.msg == 1 && y.c.dcd == 1 && y.c.shape == 2
           && !rsecFrmIgrGet(&y, &l)
           , "parity: at loss 50 G' taken, by decode from a data and a parity shard");
        free(m1);
        rsecFrmIgrFini(&y);
sgDone:
        drop(&sg);
        drop(&sg2);
      }
      /* under the gate: short of one fragment, dropped uncounted */
      {
        struct cfg *cg;

        cg = &Cfgs[2];
        setIgr(&y, cg, 4);
        rsecFrmIgrInit(&y);
        if (!(h = malloc(3))) {
          fprintf(stderr, "out of memory at line %d\n", __LINE__);
          exit(2);
        }
        memset(h, 0, 3);
        rsecFrmIgrPut(&y, Dsts[0], h, 3);
        check(!rsecFrmIgrGet(&y, &l1) && !y.c.frg && !y.c.hash, "hostile: a datagram short of a fragment, dropped uncounted");
        free(h);
        rsecFrmIgrFini(&y);
      }
    }

    /* the size functions, against their own arithmetic by hand: the
     * overhead is the tag, the gate and 6; the longest message the most
     * k whose k + m is within 256, times the shard, 498 here:
     *   loss 0   k 256, 127488
     *   loss 6   k 241, (1446 + 47) / 94 = 15, 256 (k 242 1499 / 94 =
     *            15, 257), 120018
     *   loss 10  k 230 (above), 114540
     *   loss 99  k 2, 99 x 2 = 198, 200 (k 3 300), 996
     *   loss 100 none */
    check(rsecFrmShard(508, 7, 4) == 491 && rsecFrmShard(508, 4, 0) == 498
       && !rsecFrmShard(10, 4, 0)
       && rsecFrmShard(16394, 4, 0) == 16384 && !rsecFrmShard(16395, 4, 0)
       , "size: shard by hand");
    check(rsecFrmMax(508, 4, 0, 0) == 127488 && rsecFrmMax(508, 4, 0, 6) == 120018
       && rsecFrmMax(508, 4, 0, 10) == 114540 && rsecFrmMax(508, 4, 0, 99) == 996
       && !rsecFrmMax(508, 4, 0, 100) && !rsecFrmMax(10, 4, 0, 0)
       , "size: max by hand, at losses 0, 6, 10, 99 and 100");

    /* a network that duplicates every datagram: k 1 m 2 at loss 60 ((60
     * + 20) / 40 = 2), each shard twice: s0 delivers, its copy a repeat
     * delivers again, s1 late, its copy a repeat delivers by decode, s2
     * late, its copy delivers by decode: the cost the header states, one
     * delivery a duplicate at an index the train holds */
    setEgr(&x, c, 4);
    x.lossPct = 60;
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    now = 0;
    while (drainOne(&x, &now, &s));
    rsecFrmEgrFini(&x);
    check(s.n == 3, "dedup: k 1 m 2, got %u datagrams", s.n);
    setIgr(&y, c, 4);
    y.lossPct = 60;
    rsecFrmIgrInit(&y);
    for (i = 0; s.n == 3 && i < 6; ++i) {
      rsecFrmIgrPut(&y, s.i[i / 2].b, s.i[i / 2].b + DLEN, s.i[i / 2].l - DLEN);
      while ((m = rsecFrmIgrGet(&y, &l)))
        take(&d, m, l);
    }
    check(d.n == 4 && y.c.msg == 4 && y.c.dcd == 2 && y.c.late == 2 && y.c.repeat == 3 && !y.c.dup
       , "dedup: each repeat delivered, got %u msg %u dcd %u late %u repeat %u dup %u", d.n, y.c.msg, y.c.dcd, y.c.late,
         y.c.repeat, y.c.dup);
    for (i = 0; i < d.n; ++i)
      check(d.i[i].l == p + 1 + 10 && !d.i[i].b[p] && !memcmp(d.i[i].b + p + 1, b + p + 4, 10), "dedup: delivery %u the message", i);
    rsecFrmIgrFini(&y);
    drop(&d);
    drop(&s);

    /* past dgramMax: a good datagram with more fragments behind it,
     * dropped whole and uncounted at dgramMax + 1; at dgramMax each
     * copy, k 1 m 0, is a re-send past its train, delivered again */
    {
      unsigned char *big;
      unsigned int bl;

      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 9, 0, 10);
      rsecFrmEgrPut(&x, b, ml, 0);
      l = rsecFrmEgrGet(&x, 0, &g) - DLEN;
      if (!(big = malloc(c->dgramMax + l))) {
        fprintf(stderr, "out of memory at line %d\n", __LINE__);
        exit(2);
      }
      for (bl = 0; bl <= c->dgramMax; bl += l)
        memcpy(big + bl, g + DLEN, l);
      rsecFrmEgrSent(&x, 0);
      rsecFrmEgrFini(&x);
      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      check(rsecFrmIgrPut(&y, Dsts[0], big, c->dgramMax + 1) == 1 && !rsecFrmIgrGet(&y, &l2) && !y.c.frg
         , "oversize: dgramMax + 1 bytes, dropped uncounted");
      check(rsecFrmIgrPut(&y, Dsts[0], big, c->dgramMax) == 1, "oversize: at dgramMax, taken");
      for (i = 0; (m = rsecFrmIgrGet(&y, &l2)); ++i)
        free(m);
      /* the cut copy's header is parsed, its end refused */
      check(i == c->dgramMax / l && i == y.c.msg
         && y.c.frg == i + (c->dgramMax % l >= c->tagSize + 5)
         , "oversize: at dgramMax the same bytes parse, %u copies, %u delivered, frg %u", c->dgramMax / l, i, y.c.frg);
      rsecFrmIgrFini(&y);
      free(big);
    }

    /* a mixed-sender datagram under tagOwner: the first sender keyed the
     * gate, so its fragment is its word, and the fragment claiming another
     * goes no further */
    c = &Cfgs[0];
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 1, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    ml = mkMsg(b, c, 0, 1, 2, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    now = 0;
    drainOne(&x, &now, &s);
    rsecFrmEgrFini(&x);
    check(s.n == 1 && s.i[0].l == DLEN + 2 * (c->tagSize + 5 + 10) + MAC, "mixed: two senders packed in one datagram");
    newIgr(c, 0, 4, &s, &d, &yc);
    check(d.n == 2 && !yc.hash, "mixed: without tagOwner the gate alone says nothing of the sender");
    drop(&d);
    setIgr(&y, c, 4);
    y.tagOwner = 1;
    rsecFrmIgrInit(&y);
    rsecFrmIgrPut(&y, Dsts[0], s.i[0].b + DLEN, s.i[0].l - DLEN);
    for (i = 0; (m = rsecFrmIgrGet(&y, &l2)); ++i) {
      check(m[DLEN] == 0, "mixed: under tagOwner only the first sender's fragment delivered");
      free(m);
    }
    check(i == 1 && y.c.hash == 1, "mixed: under tagOwner, %u delivered, gate refusals %u", i, y.c.hash);
    rsecFrmIgrFini(&y);
    /* a fragment's geometry is egress's for its length and the declared
     * loss: a holder of the key cannot choose what an entry and a decode
     * cost.  Regated by hand at loss 60, where k 1 leaves with m (60 +
     * 20) / 40 = 2 and k 3 with (180 + 20) / 40 = 5: k-1 raised, a shard
     * that would hide a longer message, its m its k's parity; m one
     * under and one over k 1's; past msgMax; and the caller's refusal
     * goes before any entry */
    {
      unsigned char h[64];
      unsigned int hl;
      unsigned int hp;

      memset(h, 0, sizeof (h));
      h[c->tagSize + 3] = 0;                    /* pad */
      h[c->tagSize + 4] = 10;                   /* shard 10 */
      hl = c->tagSize + 5 + 10;
      hp = hl + MAC;
      /* k 3 m 5 of a 30-byte message, which egress sends as k 1 */
      h[c->tagSize] = 2;
      h[c->tagSize + 1] = 5;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      setIgr(&y, c, 4);
      y.lossPct = 60;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(y.c.shape == 1 && !y.c.msg && !y.c.evict, "geometry: k that egress would not derive refused, shape %u", y.c.shape);
      /* k 1 m 1 and k 1 m 3: no egress at loss 60 sends them */
      h[c->tagSize] = 0;
      h[c->tagSize + 1] = 1;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(y.c.shape == 2 && !y.c.msg && !y.c.evict && !rsecFrmIgrGet(&y, &l2)
         , "geometry: k 1 m 1 at loss 60, under its parity 2, refused, shape %u msg %u", y.c.shape, y.c.msg);
      h[c->tagSize + 1] = 3;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(y.c.shape == 3 && !y.c.msg && !y.c.evict && !rsecFrmIgrGet(&y, &l2)
         , "geometry: k 1 m 3 at loss 60, over its parity 2, refused, shape %u msg %u", y.c.shape, y.c.msg);
      /* the same as k 1, m 2: taken */
      h[c->tagSize + 1] = 2;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(y.c.shape == 3 && y.c.msg == 1, "geometry: k 1 m 2 at loss 60 taken, shape %u msg %u", y.c.shape, y.c.msg);
      if ((m = rsecFrmIgrGet(&y, &l2)))
        free(m);
      rsecFrmIgrFini(&y);
      /* past msgMax */
      setIgr(&y, c, 4);
      y.lossPct = 60;
      y.msgMax = 9;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(y.c.shape == 1 && !y.c.msg, "geometry: past msgMax refused, shape %u", y.c.shape);
      rsecFrmIgrFini(&y);
      /* the caller's refusal, a first fragment: no entry, a message's count */
      setIgr(&y, c, 4);
      y.lossPct = 60;
      TagYes = TagAsked = 0;
      y.tagOk = refuseTag;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, Dsts[0], h, hp);
      check(!y.c.msg && !y.c.shape && y.c.refused == 1 && y.c.refusedMsg == 1 && !rsecFrmIgrGet(&y, &l2)
         , "tagOk: the caller's refusal, no entry, nothing delivered");
      rsecFrmIgrFini(&y);
    }
    /* what the gate does not say: a flip re-gated by a holder of its key
     * is carried and delivered, the end's to judge */
    {
      unsigned int gl;

      gl = s.i[0].l - DLEN - MAC;
      s.i[0].b[DLEN + c->tagSize + 7] ^= 1;
      halfsiphash(s.i[0].b + DLEN, gl, GateKey, s.i[0].b + DLEN + gl);
      newIgr(c, 0, 4, &s, &d, &yc);
      check(d.n == 2 && !yc.hash, "a flip re-gated: the gate passes it, the framer judges nothing inside");
      drop(&d);
    }
    drop(&s);
    /* a tag in flight is found by its address and tag, and an address
     * longer than an entry's is never compared past that entry's bytes,
     * an empty message's its prefix and five (seen only under
     * -fsanitize=address) */
    {
      unsigned char a[1 + 16 + 7 + 4];

      c = &Cfgs[0];
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      memset(a, 0, sizeof (a));
      a[0] = 1;
      a[1] = 'a';
      check(rsecFrmEgrPut(&x, a, 1 + 1 + c->tagSize + 4, 0) == 1, "addresses: an empty message to a 1-byte address");
      a[0] = 16;
      memset(a + 1, 'b', 16);
      check(rsecFrmEgrPut(&x, a, 1 + 16 + c->tagSize + 4, 0) == 1, "addresses: the same tag to a 16-byte address, its own");
      memset(a, 0, sizeof (a));
      a[0] = 1;
      a[1] = 'a';
      check(rsecFrmEgrPut(&x, a, 1 + 1 + c->tagSize + 4, 0) == 2, "addresses: the first again, in flight");
      rsecFrmEgrFini(&x);
    }
    /* a gate-passed fragment that cannot be parsed ends its datagram,
     * counted: k + m past 256, an index past k + m, a shard size cut by
     * the datagram's end, a shard past it */
    {
      unsigned char h[64];
      unsigned int hl;
      unsigned int ci;

      c = &Cfgs[0];
      for (ci = 0; ci < 4; ++ci) {
        memset(h, 0, sizeof (h));
        h[c->tagSize + 4] = 10;                 /* shard 10 */
        hl = c->tagSize + 5 + 10;
        if (!ci) {
          h[c->tagSize] = 255;                  /* k 256 */
          h[c->tagSize + 1] = 1;                /* m 1 */
        } else if (ci == 1)
          h[c->tagSize + 2] = 1;                /* index 1 of k 1 m 0 */
        else if (ci == 2) {
          h[c->tagSize + 4] = 0x80;             /* a two-byte size, one byte left */
          hl = c->tagSize + 5;
        } else
          hl = c->tagSize + 5 + 4;              /* four of its ten bytes */
        gateSign(GateKey, Dsts[0], h + hl, h, hl);
        setIgr(&y, c, 4);
        rsecFrmIgrInit(&y);
        rsecFrmIgrPut(&y, Dsts[0], h, hl + MAC);
        check(y.c.frg == 1 && y.c.shape == 1 && !y.c.hash && !y.c.msg && !rsecFrmIgrGet(&y, &l2)
           , "unparsed %u: counted as its shape, frg %u shape %u", ci, y.c.frg, y.c.shape);
        rsecFrmIgrFini(&y);
      }
      /* a shard longer than its message's own: k 1, shard 10, padding 5,
       * a 5-byte message egress sends in a 5-byte shard */
      memset(h, 0, sizeof (h));
      h[c->tagSize + 3] = 5;
      h[c->tagSize + 4] = 10;
      hl = c->tagSize + 5 + 10;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, Dsts[0], h, hl + MAC);
      check(y.c.shape == 1 && !y.c.msg && !rsecFrmIgrGet(&y, &l2), "geometry: padding past k refused, shape %u", y.c.shape);
      rsecFrmIgrFini(&y);
      /* padding under k past the message: k 2, a shard of no bytes,
       * padding 1 */
      memset(h, 0, sizeof (h));
      h[c->tagSize] = 1;
      h[c->tagSize + 3] = 1;
      hl = c->tagSize + 5;
      gateSign(GateKey, Dsts[0], h + hl, h, hl);
      setIgr(&y, c, 4);
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, Dsts[0], h, hl + MAC);
      check(y.c.shape == 1 && !y.c.msg && !rsecFrmIgrGet(&y, &l2), "geometry: padding past a message of no bytes refused, shape %u", y.c.shape);
      rsecFrmIgrFini(&y);
    }
    /* a decode whose workspace this context's memory refuses is a loss,
     * counted and noticed as an eviction's, the k fragments it held, a
     * parity shard among them: k 2 m 1 at loss 20 ((40 + 40) / 80 = 1),
     * its first data shard and its parity, the decode's workspace
     * refused; under tagOwner, its sender's hold let go with it */
    {
      unsigned int fi;
      unsigned int rf;

      c = &Cfgs[0];
      shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
      for (rf = 0; rf < 2; ++rf) {
        setEgr(&x, c, 4);
        x.lossPct = 20;
        rsecFrmEgrInit(&x);
        ml = mkMsg(b, c, 0, 0, 1, 0, shard + 1);
        check(rsecFrmEgrPut(&x, b, ml, 0) == 1, "decode memory: Put k 2 m 1");
        now = 0;
        while (drainOne(&x, &now, &s))
          ;
        rsecFrmEgrFini(&x);
        check(s.n == 3, "decode memory: three datagrams, got %u", s.n);
        setIgr(&y, c, 2);
        y.lossPct = 20;
        y.tagOwner = 1;
        rsecFrmIgrInit(&y);
        RefuseSize = rf ? RS_WORK_SIZE(2) : 0;
        for (fi = 0; fi < s.n; ++fi)
          if (s.i[fi].b[DLEN + c->tagSize + 2] != 1)
            rsecFrmIgrPut(&y, Dsts[0], s.i[fi].b + DLEN, s.i[fi].l - DLEN);
        RefuseSize = 0;
        m = rsecFrmIgrGet(&y, &l2);
        if (!rf)
          check(m && l2 == DLEN + c->tagSize + 1 + shard + 1 && !m[DLEN + c->tagSize]
             && y.c.msg == 1 && y.c.dcd == 1 && !y.c.evict
             , "decode memory: unrefused, the message by its parity, msg %u dcd %u", y.c.msg, y.c.dcd);
        else
          check(m && l2 == DLEN + c->tagSize + 1 && m[DLEN + c->tagSize] == 2
             && !y.c.msg && y.c.evict == 1
             , "decode memory: refused, a loss of its two fragments, k with a parity shard, msg %u evict %u", y.c.msg, y.c.evict);
        if (m)
          free(m);
        check(!rsecFrmIgrGet(&y, &l2), "decode memory: nothing more");
        /* the refused decode's sender, 0, holds nothing: on the table of
         * 2, A of sender 0 and B of sender 1, one shard each of k 3
         * (m (60 + 40) / 80 = 1 at loss 20), sender 1's new tag C evicts
         * B, its own, sender 0 holding no more than it */
        if (rf) {
          struct list sh[3];

          for (fi = 0; fi < 3; ++fi) {
            memset(&sh[fi], 0, sizeof (sh[fi]));
            setEgr(&x, c, 4);
            x.lossPct = 20;
            rsecFrmEgrInit(&x);
            ml = mkMsg(b, c, 0, fi ? 1 : 0, 31 + fi, 0, 3 * shard);
            rsecFrmEgrPut(&x, b, ml, 0);
            now = 0;
            while (drainOne(&x, &now, &sh[fi]))
              ;
            rsecFrmEgrFini(&x);
            rsecFrmIgrPut(&y, sh[fi].i[0].b, sh[fi].i[0].b + DLEN, sh[fi].i[0].l - DLEN);
          }
          m = rsecFrmIgrGet(&y, &l2);
          check(m && l2 == DLEN + c->tagSize + 1 && m[DLEN + c->tagSize] == 1 && m[DLEN + 2] == 32 && !rsecFrmIgrGet(&y, &l2) && y.c.evict == 2
             , "decode memory: its sender's hold let go, sender 1's tag evicts its own B (32), got %u", m ? m[DLEN + 2] : 0);
          if (m)
            free(m);
          for (fi = 0; fi < 3; ++fi)
            drop(&sh[fi]);
        }
        rsecFrmIgrFini(&y);
        drop(&s);
      }
    }
    /* memory: each allocation a framer makes refused in turn, one a run,
     * until a run makes none.  An Init refused is 0 and sets nothing, and
     * its Fini releases nothing; a Put refused is -1 and takes nothing,
     * so the message Put again is taken, not found in flight; an ingress
     * refusal costs a fragment or is a loss, never a delivery that is not
     * a message sent, and the trains fed again deliver; and each run's
     * Fini, the deliveries released, leaves no block of the framer's */
    {
      struct list sent;
      struct list st;
      struct list t[4];
      unsigned int h;
      unsigned int run;
      unsigned int refused;
      unsigned int fi;
      unsigned int pass;
      unsigned int bad;
      unsigned int dm1;
      unsigned int dm2;

      c = &Cfgs[0];
      shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
      h = DLEN + c->tagSize;
      memset(&sent, 0, sizeof (sent));
      memset(&st, 0, sizeof (st));
      /* the egress at loss 50, where m is k ((50k + 25) / 50): k 2 m 2
       * and k 1 m 1 to one address, k 1 m 1 to another */
      for (run = 1, refused = 1; refused; ++run) {
        Calls = 0;
        RefuseAt = run;
        Live = 0;
        setEgr(&x, c, 4);
        x.lossPct = 50;
        x.free = frmFree;
        if (!rsecFrmEgrInit(&x)) {
          check(Calls == run && !x.opaque, "memory: egress Init refused at call %u, 0 and nothing set", run);
          rsecFrmEgrFini(&x);
          check(!Live, "memory: egress Init refused at call %u, %ld blocks held", run, Live);
          continue;
        }
        for (fi = 0; fi < 3; ++fi) {
          ml = mkMsg(b, c, fi == 1, 0, 41 + fi, 0, fi == 1 ? shard : fi ? 10 : 2 * shard);
          if ((rc = rsecFrmEgrPut(&x, b, ml, 0)) == -1) {
            check(Calls >= run, "memory: egress Put %u refused, no call refused", fi);
            rc = rsecFrmEgrPut(&x, b, ml, 0);
            check(rc == 1, "memory: egress Put %u refused at call %u took nothing: Put again %d", fi, run, rc);
          } else
            check(rc == 1, "memory: egress Put %u at call %u: %d", fi, run, rc);
          add(&sent, b, ml);
        }
        now = 0;
        while (drainOne(&x, &now, &st))
          ;
        refused = Calls >= run;
        rsecFrmEgrFini(&x);
        check(!Live, "memory: egress at call %u, %ld blocks held past Fini", run, Live);
        RefuseAt = 0;
        setIgr(&y, c, 4);
        y.lossPct = 50;
        rsecFrmIgrInit(&y);
        for (fi = 0; fi < st.n; ++fi) {
          rsecFrmIgrPut(&y, st.i[fi].b, st.i[fi].b + DLEN, st.i[fi].l - DLEN);
          while ((m = rsecFrmIgrGet(&y, &l2)))
            take(&d, m, l2);
        }
        for (bad = 0, fi = 0; fi < d.n; ++fi)
          if (!isSent(&sent, c, d.i[fi].b, d.i[fi].l) || d.i[fi].b[h])
            ++bad;
        /* k + m 4, 2 and 2: no two fragments of a tag share a datagram,
         * and a full shard fills one */
        check(d.n == 3 && !bad && y.c.msg == 3 && st.n == 8
           , "memory: egress at call %u, its eight datagrams deliver its three messages: %u, %u not sent", run, d.n, bad);
        rsecFrmIgrFini(&y);
        drop(&d);
        drop(&st);
        drop(&sent);
      }
      check(run - 2 == 7, "memory: the egress refused at %u calls, Init's four and each Put's one", run - 2);
      /* the ingress at loss 20, under tagOwner and a caller refusing
       * sequence 53: k 2 m 1 ((40 + 40) / 80 = 1) decoded from its first
       * data shard and its parity, k 1 m 0 ((20 + 40) / 80 = 0), k 2 m 1
       * refused and marked, its mark spent by its three, the stream fed
       * twice, the k 2 m 1's second send a repeat that decodes again;
       * then a k 1 put and never got, released by Fini */
      memset(t, 0, sizeof (t));
      ml = train(&t[0], c, b, 0, 0, 51, 20, shard + 1);
      add(&sent, b, ml);
      ml = train(&t[1], c, b, 0, 1, 52, 20, 10);
      add(&sent, b, ml);
      ml = train(&t[2], c, b, 0, 0, 53, 20, 2 * shard);
      add(&sent, b, ml);
      ml = train(&t[3], c, b, 0, 1, 54, 20, 10);
      add(&sent, b, ml);
      check(t[0].n == 3 && t[1].n == 1 && t[2].n == 3 && t[3].n == 1, "memory: the ingress's trains");
      if (t[0].n != 3 || t[2].n != 3)
        goto memDone;
      add(&st, t[1].i[0].b, t[1].i[0].l);
      add(&st, t[0].i[0].b, t[0].i[0].l);
      add(&st, t[2].i[0].b, t[2].i[0].l);
      add(&st, t[0].i[2].b, t[0].i[2].l);
      add(&st, t[2].i[1].b, t[2].i[1].l);
      add(&st, t[2].i[2].b, t[2].i[2].l);
      for (run = 1, refused = 1; refused; ++run) {
        Calls = 0;
        RefuseAt = run;
        Live = 0;
        setIgr(&y, c, 4);
        y.lossPct = 20;
        y.free = frmFree;
        y.tagOwner = 1;
        y.tagOk = seqTag;
        TagSeq = 53;
        if (!rsecFrmIgrInit(&y)) {
          check(Calls == run && !y.opaque, "memory: ingress Init refused at call %u, 0 and nothing set", run);
          rsecFrmIgrFini(&y);
          check(!Live, "memory: ingress Init refused at call %u, %ld blocks held", run, Live);
          continue;
        }
        bad = dm1 = dm2 = 0;
        for (pass = 0; pass < 2; ++pass)
          for (fi = 0; fi < st.n; ++fi) {
            rsecFrmIgrPut(&y, st.i[fi].b, st.i[fi].b + DLEN, st.i[fi].l - DLEN);
            while ((m = rsecFrmIgrGet(&y, &l2))) {
              if (!isSent(&sent, c, m, l2) || m[DLEN + 2] == 53 || m[DLEN + 2] == 54)
                ++bad;
              else if (!m[h] && m[DLEN + 2] == 51)
                ++dm1;
              else if (!m[h] && m[DLEN + 2] == 52)
                ++dm2;
              frmFree(m);
            }
          }
        rsecFrmIgrPut(&y, t[3].i[0].b, t[3].i[0].b + DLEN, t[3].i[0].l - DLEN);
        refused = Calls >= run;
        if (!refused)
          check(dm1 == 2 && dm2 == 2 && y.c.dcd == 2 && y.c.refusedMsg == 2 && y.c.msg == 5
             , "memory: unrefused, k 2 m 1 and k 1 each twice by the re-sent train, msg %u dcd %u refusedMsg %u", y.c.msg,
               y.c.dcd, y.c.refusedMsg);
        rsecFrmIgrFini(&y);
        check(!bad && dm1 && dm2, "memory: ingress refused at call %u, %u deliveries not sent, delivered %u and %u", run, bad, dm1, dm2);
        check(!Live, "memory: ingress at call %u, %ld blocks held past Fini", run, Live);
      }
      RefuseAt = 0;
      check(run - 2 >= 14, "memory: the ingress refused at %u calls, Init's three, each entry's two, each mark, the decode's workspace", run - 2);
memDone:
      for (fi = 0; fi < 4; ++fi)
        drop(&t[fi]);
      drop(&st);
      drop(&sent);
    }
    /* Init refuses tagOwner past the tag and sets nothing, and its Fini
     * releases nothing */
    c = &Cfgs[0];
    setIgr(&y, c, 4);
    y.tagOwner = c->tagSize + 1;
    check(!rsecFrmIgrInit(&y) && !y.opaque, "init: tagOwner past the tag refused");
    rsecFrmIgrFini(&y);
    setIgr(&y, c, 4);
    y.tagOwner = c->tagSize;
    check(rsecFrmIgrInit(&y) == 1 && y.opaque, "init: tagOwner at the tag's last byte taken");
    rsecFrmIgrFini(&y);
    /* a Sent with nothing packed counts nothing: the datagram's second */
    setEgr(&x, c, 4);
    rsecFrmEgrInit(&x);
    ml = mkMsg(b, c, 0, 0, 61, 0, 10);
    rsecFrmEgrPut(&x, b, ml, 0);
    check(rsecFrmEgrGet(&x, 0, &g) != 0, "sent: the datagram");
    rsecFrmEgrSent(&x, 0);
    rsecFrmEgrSent(&x, 0);
    check(x.c.frg == 1 && x.c.msg == 1, "sent: a second Sent, nothing packed, counts nothing: frg %u msg %u", x.c.frg, x.c.msg);
    rsecFrmEgrFini(&x);
    /* the delay is four bytes, so packed delays pass a quarter of the
     * clock only where a long is 32 bits: there, two k 1 shards at a
     * quarter each, packed, pace the next datagram a quarter, not their
     * sum */
    if (~0UL / 4 < 0xffffffffUL) {
      setEgr(&x, c, 4);
      rsecFrmEgrInit(&x);
      ml = mkMsg(b, c, 0, 0, 63, ~0UL / 4, 10);
      rsecFrmEgrPut(&x, b, ml, 0);
      ml = mkMsg(b, c, 0, 0, 64, ~0UL / 4, 10);
      rsecFrmEgrPut(&x, b, ml, 0);
      l = rsecFrmEgrGet(&x, ~0UL / 4, &g);
      check(l && x.c.frg == 0, "pace: the two packed");
      rsecFrmEgrSent(&x, ~0UL / 4);
      check(x.c.frg == 2, "pace: two fragments in the datagram, %u", x.c.frg);
      ml = mkMsg(b, c, 0, 0, 65, 0, 10);
      rsecFrmEgrPut(&x, b, ml, ~0UL / 4);
      check(rsecFrmEgrDue(&x, &due) && due == ~0UL / 4 * 2, "pace: the packed sum held to a quarter, due %lu", due);
      rsecFrmEgrFini(&x);
    } else
      printf("pace: a quarter of the clock is past a 4-byte delay's sum here; the clamp runs where a long is 32 bits\n");
    /* a train whose k + m fragments have all come, one fragment again
     * under tagOwner: a new train, its sender's hold for the old let
     * go -- on a table of 2 at loss 40, sender 0's A (k 1 m 1, (40 +
     * 30) / 60 = 1) delivered, spent and sent again, sender 1's B (k 3
     * m 2, (120 + 30) / 60 = 2) in flight, sender 1's new C evicts B,
     * its own, sender 0 holding no more than it */
    {
      struct list t[3];

      memset(t, 0, sizeof (t));
      train(&t[0], c, b, 0, 0, 71, 40, 10);
      train(&t[1], c, b, 0, 1, 72, 40, 3 * shard);
      train(&t[2], c, b, 0, 1, 73, 40, 3 * shard);
      check(t[0].n == 2 && t[1].n == 5, "spent: k 1 m 1 and k 3 m 2, got %u and %u datagrams", t[0].n, t[1].n);
      if (t[0].n != 2)
        goto spentDone;
      setIgr(&y, c, 2);
      y.lossPct = 40;
      y.tagOwner = 1;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t[0].i[0].b, t[0].i[0].b + DLEN, t[0].i[0].l - DLEN);
      if ((m = rsecFrmIgrGet(&y, &l2)))
        free(m);
      rsecFrmIgrPut(&y, t[0].i[1].b, t[0].i[1].b + DLEN, t[0].i[1].l - DLEN);
      rsecFrmIgrPut(&y, t[0].i[0].b, t[0].i[0].b + DLEN, t[0].i[0].l - DLEN);
      m = rsecFrmIgrGet(&y, &l2);
      check(m && l2 == DLEN + c->tagSize + 1 + 10 && !m[DLEN + c->tagSize] && m[DLEN + 2] == 71 && y.c.msg == 2, "spent: one fragment again, a new train delivered, msg %u", y.c.msg);
      if (m)
        free(m);
      rsecFrmIgrPut(&y, t[1].i[0].b, t[1].i[0].b + DLEN, t[1].i[0].l - DLEN);
      rsecFrmIgrPut(&y, t[2].i[0].b, t[2].i[0].b + DLEN, t[2].i[0].l - DLEN);
      m = rsecFrmIgrGet(&y, &l2);
      check(m && l2 == DLEN + c->tagSize + 1 && m[DLEN + c->tagSize] == 1 && m[DLEN + 2] == 72 && y.c.evict == 1 && !rsecFrmIgrGet(&y, &l2)
         , "spent: the old train's hold let go, sender 1's C evicts its own B (72), got %u", m ? m[DLEN + 2] : 0);
      if (m)
        free(m);
      rsecFrmIgrFini(&y);
spentDone:
      for (i = 0; i < 3; ++i)
        drop(&t[i]);
    }
    /* a refused train on a full table takes the
     * mark least recently fed: on a table of 2, A (k 3) in flight and
     * R1's mark, R2's refusal takes R1's mark, leaving R1's train
     * unmarked, A goes on, and R1's next fragment is asked anew */
    {
      struct list t[3];

      memset(t, 0, sizeof (t));
      train(&t[0], c, b, 0, 0, 80, 0, 3 * shard);
      train(&t[1], c, b, 0, 0, 81, 0, 2 * shard);
      train(&t[2], c, b, 0, 1, 81, 0, 2 * shard);
      setIgr(&y, c, 2);
      y.tagOk = seqTag;
      TagSeq = 81;
      TagAsked = 0;
      rsecFrmIgrInit(&y);
      rsecFrmIgrPut(&y, t[0].i[0].b, t[0].i[0].b + DLEN, t[0].i[0].l - DLEN);
      rsecFrmIgrPut(&y, t[1].i[0].b, t[1].i[0].b + DLEN, t[1].i[0].l - DLEN);
      rsecFrmIgrPut(&y, t[2].i[0].b, t[2].i[0].b + DLEN, t[2].i[0].l - DLEN);
      check(y.c.refusedMsg == 2 && y.c.unmarked == 1 && !rsecFrmIgrGet(&y, &l2)
         , "mark: R2 refused on a full table, a mark given up: unmarked %u", y.c.unmarked);
      rsecFrmIgrPut(&y, t[1].i[1].b, t[1].i[1].b + DLEN, t[1].i[1].l - DLEN);
      check(TagAsked == 4, "mark: R1's next fragment asked anew, asked %u", TagAsked);
      rsecFrmIgrPut(&y, t[0].i[1].b, t[0].i[1].b + DLEN, t[0].i[1].l - DLEN);
      rsecFrmIgrPut(&y, t[0].i[2].b, t[0].i[2].b + DLEN, t[0].i[2].l - DLEN);
      m = rsecFrmIgrGet(&y, &l2);
      check(m && l2 == DLEN + c->tagSize + 1 + 3 * shard && !m[DLEN + c->tagSize] && m[DLEN + 2] == 80 && !y.c.evict, "mark: A delivered, nothing evicted");
      if (m)
        free(m);
      rsecFrmIgrFini(&y);
      for (i = 0; i < 3; ++i)
        drop(&t[i]);
    }
    free(b);
  }

  /* the rule: m the caller's of the tag and k, at both ends */
  {
    struct cfg *c;
    struct rsecFrmEgr x;
    struct rsecFrmIgr y;
    struct list t;
    unsigned char *b;
    unsigned char *m;
    unsigned long now;
    unsigned int shard;
    unsigned int ml;
    unsigned int l2;
    unsigned int seq;
    unsigned int k;
    unsigned int i;
    int ok;

    c = &Cfgs[0];
    shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
    if (!(b = malloc(DLEN + c->tagSize + 4 + 4 * shard))) {
      fprintf(stderr, "out of memory at line %d\n", __LINE__);
      exit(2);
    }
    /* seq 3 and 5 at k 3: m (3 + 3) % 7 = 6 and (5 + 3) % 7 = 1; the
     * loss of 10 gives k 3 (30 + 45) / 90 = 0 */
    for (seq = 3; seq <= 5; seq += 2) {
      memset(&t, 0, sizeof (t));
      setEgr(&x, c, 4);
      x.parity = tagRule;
      x.parityCtx = &RuleAsked;
      x.lossPct = 100;
      RuleAsked = 0;
      check(rsecFrmEgrInit(&x) == 1, "rule: Init takes a lossPct of 100, unread under a rule");
      ml = mkMsg(b, c, 0, 1, seq, 0, 3 * shard - 1);
      check(rsecFrmEgrPut(&x, b, ml, 0) == 1 && RuleAsked == 1, "rule: Put asks the rule once, asked %u", RuleAsked);
      now = 0;
      while (drainOne(&x, &now, &t))
        ;
      rsecFrmEgrFini(&x);
      k = 3;
      ok = t.n == k + (seq + k) % 7;
      for (i = 0; i < t.n; ++i)
        ok &= t.i[i].b[DLEN + c->tagSize] == k - 1 && t.i[i].b[DLEN + c->tagSize + 1] == (seq + k) % 7
           && t.i[i].b[DLEN + c->tagSize + 2] == i;
      check(ok, "rule: seq %u's every fragment m %u, the rule's at k 3, %u fragments", seq, (seq + k) % 7, t.n);
      /* the rule's ingress delivers it from its k fragments past the
       * first parity shard's worth, a decode where m > 0 */
      setIgr(&y, c, 4);
      y.parity = tagRule;
      check(rsecFrmIgrInit(&y) == 1, "rule: IgrInit");
      for (i = t.n - k; i < t.n; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      m = rsecFrmIgrGet(&y, &l2);
      check(m && !m[DLEN + c->tagSize] && l2 == ml - 3 && !memcmp(m + DLEN + c->tagSize + 1, b + DLEN + c->tagSize + 4, ml - (DLEN + c->tagSize + 4))
         && !y.c.shape && y.c.dcd == (t.n > k), "rule: seq %u delivered by the rule's ingress, decodes %u", seq, y.c.dcd);
      if (m)
        free(m);
      rsecFrmIgrFini(&y);
      /* an ingress of the loss refuses every fragment: its m is not the
       * loss's */
      setIgr(&y, c, 4);
      y.lossPct = 10;
      check(rsecFrmIgrInit(&y) == 1, "rule: IgrInit of the loss");
      for (i = 0; i < t.n; ++i)
        rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
      check(!rsecFrmIgrGet(&y, &l2) && y.c.shape == t.n, "rule: seq %u refused by an ingress of the loss, shape %u", seq, y.c.shape);
      rsecFrmIgrFini(&y);
      drop(&t);
    }
    /* a train of the loss, m 0 at k 3, refused by the rule's ingress,
     * whose m for seq 3 is 6 */
    memset(&t, 0, sizeof (t));
    train(&t, c, b, 0, 1, 3, 10, 3 * shard - 1);
    setIgr(&y, c, 4);
    y.parity = tagRule;
    check(rsecFrmIgrInit(&y) == 1, "rule: IgrInit");
    for (i = 0; i < t.n; ++i)
      rsecFrmIgrPut(&y, t.i[i].b, t.i[i].b + DLEN, t.i[i].l - DLEN);
    check(t.n == 3 && !rsecFrmIgrGet(&y, &l2) && y.c.shape == 3, "rule: a train of the loss refused by the rule's ingress, shape %u", y.c.shape);
    rsecFrmIgrFini(&y);
    drop(&t);
    /* a rule's k + m past 256: refused at Put, nothing taken */
    setEgr(&x, c, 4);
    x.parity = tagRule;
    check(rsecFrmEgrInit(&x) == 1, "rule: EgrInit");
    ml = mkMsg(b, c, 0, 1, 0xee, 0, 2 * shard);
    check(rsecFrmEgrPut(&x, b, ml, 0) == -1 && !rsecFrmEgrDue(&x, &now), "rule: a k + m past 256 refused at Put");
    rsecFrmEgrFini(&x);
    free(b);
  }

  /* a repeat ends a delivered train: a train of one data shard and its
   * parity at the loss, delivered at its first fragment; a straggler at
   * a new index is eaten, a fragment at an index the train holds is a
   * new send's, delivered again, as is a datagram the network
   * duplicates; and the egress takes a Put of a copy already leaving as
   * that copy again, after its last shard, never folded into it */
  {
    struct rsecFrmEgr x;
    struct rsecFrmIgr y;
    struct cfg *c;
    struct list t;
    struct list w;
    unsigned char *b;
    unsigned char *m;
    unsigned long now;
    unsigned int shard;
    unsigned int ml;
    unsigned int l;
    unsigned int i;

    c = &Cfgs[0];
    shard = rsecFrmShard(c->dgramMax, c->tagSize, c->dtgHashSize);
    if (!(b = malloc(DLEN + c->tagSize + 4 + 4 * shard))) {
      fprintf(stderr, "out of memory at line %d\n", __LINE__);
      exit(2);
    }
    memset(&t, 0, sizeof (t));
    train(&t, c, b, 0, 1, 21, 80, shard / 2);
    check(t.n >= 3, "repeat: a train of one data shard and parity at 80%%, %u fragments", t.n);
    setIgr(&y, c, 4);
    y.lossPct = 80;
    rsecFrmIgrInit(&y);
    rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
    while ((m = rsecFrmIgrGet(&y, &l)))
      free(m);
    rsecFrmIgrPut(&y, t.i[1].b, t.i[1].b + DLEN, t.i[1].l - DLEN);
    check(y.c.msg == 1 && y.c.late == 1 && !y.c.repeat, "repeat: a straggler at a new index eaten (msg %u, late %u)",
          y.c.msg, y.c.late);
    rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
    l = 0;
    m = rsecFrmIgrGet(&y, &l);
    check(m && y.c.msg == 2 && y.c.repeat == 1 && l == DLEN + c->tagSize + 1 + shard / 2 && !m[DLEN + c->tagSize]
       && !memcmp(m + DLEN + c->tagSize + 1, b + DLEN + c->tagSize + 4, shard / 2)
       , "repeat: a fragment at an index the train held is a new train, the message delivered (msg %u, repeat %u)",
         y.c.msg, y.c.repeat);
    free(m);
    /* the network's duplicate of that datagram: delivered once more */
    rsecFrmIgrPut(&y, t.i[0].b, t.i[0].b + DLEN, t.i[0].l - DLEN);
    while ((m = rsecFrmIgrGet(&y, &l)))
      free(m);
    check(y.c.msg == 3 && y.c.repeat == 2, "repeat: a datagram duplicated delivers once more (msg %u)", y.c.msg);
    rsecFrmIgrFini(&y);
    /* egress: no shard gone, the Put is that message (2); one gone, it
     * is the copy again, its shards once more after its last */
    memset(&w, 0, sizeof (w));
    setEgr(&x, c, 4);
    x.lossPct = 80;
    memset(&Left, 0, sizeof (Left));
    x.leftCtx = &Left;
    x.left = leftCb;
    check(rsecFrmEgrInit(&x) == 1, "again: EgrInit");
    ml = mkMsg(b, c, 0, 1, 22, 0, shard / 2);
    Left.msg = b;
    Left.len = 1 + b[0] + c->tagSize;
    check(!rsecFrmEgrHas(&x, b), "has: none in the table, 0");
    check(rsecFrmEgrPut(&x, b, ml, 0) == 1 && rsecFrmEgrPut(&x, b, ml, 0) == 2 && rsecFrmEgrAgain(&x, b)
       , "again: no shard gone, folded (again %u)", x.c.again);
    i = x.c.again;
    check(rsecFrmEgrHas(&x, b) && x.c.again == i, "has: no shard gone, 1 and nothing counted");
    now = 0;
    check(drainOne(&x, &now, &w), "again: one datagram");
    check(rsecFrmEgrHas(&x, b) && !Left.n, "has: a shard gone, 1, and not told it left (%u)", Left.n);
    ++b[1];
    check(!rsecFrmEgrHas(&x, b), "has: the same tag to another address, 0");
    --b[1];
    check(!rsecFrmEgrAgain(&x, b) && rsecFrmEgrPut(&x, b, ml, now) == 1 && x.c.anew == 1
       , "again: a shard gone, not folded but taken as the copy again (anew %u)", x.c.anew);
    check(rsecFrmEgrAgain(&x, b) && rsecFrmEgrPut(&x, b, ml, now) == 2, "again: taken again already, folded");
    while (drainOne(&x, &now, &w))
      ;
    check(w.n == 2 * t.n && x.c.msg == 2, "again: the copy's %u fragments, then all again, %u sent (msg %u)", t.n, w.n,
          x.c.msg);
    check(Left.n == 2 && !Left.bad && !rsecFrmEgrHas(&x, b)
       , "left: told once for each Put taken, %u, its address and tag (%u not), and no longer had", Left.n, Left.bad);
    for (i = 0; w.n == 2 * t.n && i < t.n; ++i)
      check(w.i[i].b[DLEN + c->tagSize + 2] == i && w.i[t.n + i].b[DLEN + c->tagSize + 2] == i
         , "again: each send its indices in order, the second from 0");
    rsecFrmEgrFini(&x);
    /* the second send at the ingress: its first fragment a repeat */
    setIgr(&y, c, 4);
    y.lossPct = 80;
    rsecFrmIgrInit(&y);
    for (ml = 0, i = 0; i < w.n; ++i) {
      rsecFrmIgrPut(&y, w.i[i].b, w.i[i].b + DLEN, w.i[i].l - DLEN);
      for (; (m = rsecFrmIgrGet(&y, &l)); ++ml)
        free(m);
    }
    check(ml == 2, "again: two sends of the copy, two deliveries (%u)", ml);
    rsecFrmIgrFini(&y);
    drop(&w);
    drop(&t);
    free(b);
  }

  /* what the streams reached: every counter, or they judged nothing
   * there */
  printf("reach: frg %u hash %u dup %u late %u msg %u dcd %u evict %u\n"
    , Reach.frg, Reach.hash, Reach.dup, Reach.late, Reach.msg, Reach.dcd, Reach.evict);
  check(Reach.frg && Reach.hash && Reach.dup
     && Reach.late && Reach.msg && Reach.dcd && Reach.evict, "the streams reached every counter");
  printf("%u checks, %u failed\n", Checks, Fails);
  return (Fails ? 1 : 0);
}
