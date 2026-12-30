#include "adv.h"
#include <stdlib.h>
#include <string.h>

typedef struct Vertex Vertex;

typedef struct
{
  Vertex *dst;
  const Link *link;
} Arc;

struct Vertex
{
  uint8_t mac[6];
  Arc *arcs;
  uint32_t count;
  __int128 potential;
  __int128 distance;
  bool done;
  Vertex *first;
  Vertex *parent;
  uint32_t hops;
  uint16_t mtu;
  uint32_t loss;
  UT_hash_handle hh;
};

static Vertex *
vertex_get (Vertex **graph, const uint8_t mac[6])
{
  Vertex *node;
  HASH_FIND (hh, *graph, mac, 6, node);
  if (!node)
    {
      node = calloc (1, sizeof (*node));
      if (!node)
        return NULL;
      memcpy (node->mac, mac, 6);
      HASH_ADD (hh, *graph, mac, 6, node);
    }
  return node;
}

static __int128
weight (const Link *link, bool fallback)
{
  return (__int128)(fallback ? 1 : link->delay) + link->loss;
}

static bool
potentials (Vertex *graph)
{
  for (unsigned pass = 0; pass < HASH_COUNT (graph); pass++)
    {
      bool changed = false;
      for (Vertex *node = graph; node; node = node->hh.next)
        for (uint32_t idx = 0; idx < node->count; idx++)
          {
            Arc *arc = &node->arcs[idx];
            __int128 next = node->potential + weight (arc->link, false);
            if (next < arc->dst->potential)
              {
                arc->dst->potential = next;
                changed = true;
              }
          }
      if (!changed)
        return true;
    }
  return false;
}

static bool
better (__int128 distance, uint32_t hops, const Vertex *first,
        const Vertex *best)
{
  if (!best || !best->first || distance != best->distance)
    return !best || !best->first || distance < best->distance;
  if (hops != best->hops)
    return hops < best->hops;
  return memcmp (first->mac, best->first->mac, 6) < 0;
}

static void
dijkstra (Vertex *graph, Vertex *root, bool fallback)
{
  root->first = root;
  root->mtu = UINT16_MAX;
  for (;;)
    {
      Vertex *best = NULL;
      for (Vertex *node = graph; node; node = node->hh.next)
        if (!node->done && node->first
            && better (node->distance, node->hops, node->first, best))
          best = node;
      if (!best)
        return;
      best->done = true;
      for (uint32_t idx = 0; idx < best->count; idx++)
        {
          Arc *arc = &best->arcs[idx];
          Vertex *dst = arc->dst;
          const Link *link = arc->link;
          Vertex *first = best == root ? dst : best->first;
          __int128 distance = best->distance + weight (link, fallback)
                              + best->potential - dst->potential;
          if (dst->done || !better (distance, best->hops + 1, first, dst))
            continue;
          dst->distance = distance;
          dst->hops = best->hops + 1;
          dst->first = first;
          dst->parent = best;
          dst->mtu = best->mtu < link->mtu ? best->mtu : link->mtu;
          dst->loss = 100 - ((100 - best->loss) * (100 - link->loss) + 50) / 100;
        }
    }
}

bool
spf_run (Rt *rt, Lsa *db, bool *fallback)
{
  bool installed = false;
  Vertex *graph = NULL;
  Vertex *root = vertex_get (&graph, rt->our_mac);
  if (!root)
    return false;
  for (Lsa *lsa = db; lsa; lsa = lsa->hh.next)
    {
      if (!lsa->count)
        continue;
      Vertex *node = vertex_get (&graph, lsa->mac);
      if (!node)
        goto cleanup;
      node->arcs = calloc (lsa->count, sizeof (Arc));
      if (!node->arcs)
        goto cleanup;
      node->count = lsa->count;
      for (uint32_t idx = 0; idx < lsa->count; idx++)
        {
          node->arcs[idx].link = &lsa->links[idx];
          node->arcs[idx].dst = vertex_get (&graph, lsa->links[idx].mac);
          if (!node->arcs[idx].dst)
            goto cleanup;
        }
    }
  *fallback = !potentials (graph);
  if (*fallback)
    for (Vertex *node = graph; node; node = node->hh.next)
      node->potential = 0;
  dijkstra (graph, root, *fallback);
  if (!rt_spf_begin (rt, HASH_COUNT (graph)))
    goto cleanup;
  for (Vertex *node = graph; node; node = node->hh.next)
    {
      if (node->hops < 2)
        continue;
      Re *route = &rt->re_arr[rt->cnt++];
      memset (route, 0, sizeof (*route));
      memcpy (route->mac, node->mac, 6);
      memcpy (route->nhop_mac, node->first->mac, 6);
      memcpy (route->parent, node->parent->mac, 6);
      route->state = RT_ACT;
      route->r2d = node->hops - 1;
      route->mtu_lkg = node->mtu;
      route->loss_pct = node->loss;
      route->loss_ok = true;
      __int128 cost = node->distance - root->potential + node->potential;
      route->rt_m = cost >= RT_F_INF ? RT_F_INF - 1
                    : cost < INT64_MIN ? INT64_MIN : (int64_t)cost;
    }
  installed = true;
cleanup:
  while (graph)
    {
      Vertex *node = graph;
      HASH_DEL (graph, node);
      free (node->arcs);
      free (node);
    }
  return installed;
}
