#pragma once
#include "jove/jove.h"

namespace jove {

//
// this code is for moving past NONEs. it does so without taking the bbmap lock.
//
template <typename Result, bool RequirePub, bool MT, typename BinaryTy, typename OnBlock>
static inline Result fallthru_impl(
    BinaryTy &b,
    basic_block_index_t BBIdx,
    OnBlock &&on_block) {
  using bb_t = typename ip_icfg_base_t<MT>::vertex_descriptor;

  auto &ICFG = b.Analysis.ICFG;
  auto the_bbprop = std::ref(ICFG[basic_block_of_index(BBIdx, b)]);
  for ((void)({
         auto &bbprop = the_bbprop.get();

         if constexpr (RequirePub) {
         if constexpr (MT) {
           if (!bbprop.pub.is.test(boost::memory_order_acquire))
             (void)bbprop.pub.template shared_access<MT>();
         }
         }
         bbprop.template lock_sharable<MT>(); /* don't change on us */

         0;
       });
       ; (void)({
         the_bbprop.get().mtx.unlock_sharable();

         bb_t newbb = basic_block_of_index(BBIdx, b);
         auto &new_bbprop = ICFG[newbb];
         the_bbprop = new_bbprop;

         if constexpr (RequirePub) {
         if constexpr (MT) {
           if (!new_bbprop.pub.is.test(boost::memory_order_acquire))
             (void)bbprop_t::pub_t::template shared_lock_guard<MT>(new_bbprop.pub.mtx);
         }
         }
         new_bbprop.template lock_sharable<MT>(); /* don't change on us */

         0;
       })) {
    bb_t bb = ICFG.vertex(BBIdx);
    auto &bbprop = the_bbprop.get();

    if (bbprop.Term.Type == TERMINATOR::NONE) {
      if (unlikely(ICFG.template out_degree<false /* we are already holding */>(bb) == 0)) {
        assert(false && "cant proceed past NONE");
        abort();
      }

      basic_block_index_t NewRes =
          ICFG.index(ICFG.template adjacent_front<false /* we are already holding */>(bb));

      BBIdx = NewRes;
      continue;
    }

    bbprop_t::shared_lock_guard<MT> s_lck_bb(
        bbprop.mtx, boost::interprocess::accept_ownership);

    return on_block(bbprop, ICFG.vertex(BBIdx));
  }
}

template <typename Result, bool MT, bool MinSize, typename OnBlock>
static inline Result fallthru(binary_base_t<MT, MinSize> &b,
                              basic_block_index_t BBIdx, OnBlock &&on_block) {
  return fallthru_impl<Result, true, MT>(b, BBIdx, std::forward<OnBlock>(on_block));
}

template <typename Result, bool MT, bool MinSize, typename OnBlock>
static inline Result fallthru(const binary_base_t<MT, MinSize> &b,
                              basic_block_index_t BBIdx, OnBlock &&on_block) {
  return fallthru_impl<Result, true, MT>(b, BBIdx, std::forward<OnBlock>(on_block));
}

template <typename Result, bool MT, bool MinSize, typename OnBlock>
static inline Result fallthru_nopub(binary_base_t<MT, MinSize> &b,
                                    basic_block_index_t BBIdx,
                                    OnBlock &&on_block) {
  return fallthru_impl<Result, false, MT>(b, BBIdx, std::forward<OnBlock>(on_block));
}

template <typename OnInsert, bool MT, bool MinSize>
static bool
add_edge_fallthru(binary_base_t<MT, MinSize> &b,
                  basic_block_index_t SrcBBIdx,
                  basic_block_index_t DstBBIdx,
                  OnInsert &&on_insert) {
  auto &ICFG = b.Analysis.ICFG;

  const auto DstBB = basic_block_of_index(DstBBIdx, ICFG);

  std::optional<basic_block_index_t> MaybeRetryBBIdx;

  auto do_add_edge = [&](basic_block_index_t TheBBIdx) -> bool {
    return ICFG.template add_edge<false>(ICFG.template vertex<false>(TheBBIdx), DstBB).second;
  };

  bool res = fallthru<bool>(
      b, SrcBBIdx,
      [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) -> bool {
        if (unlikely(TheBBIdx > DstBBIdx)) {
          MaybeRetryBBIdx = TheBBIdx;
          return false;
        }

        bool inserted;

        if (TheBBIdx == DstBBIdx) {
          // Self-edge: fallthru() already holds the required lock.
          inserted = do_add_edge(TheBBIdx);
        } else {
          auto e_lck = ICFG[DstBB].template exclusive_access<MT>();

          inserted = do_add_edge(TheBBIdx);
        }

        if (inserted)
          on_insert(bbprop, TheBBIdx);

        return inserted;
      });

  if (likely(!MaybeRetryBBIdx.has_value()))
    return res;
  const auto RetryBBIdx = *MaybeRetryBBIdx;

  //
  // Slow path: the source index exceeds the destination index.
  //
  // All subsequent fallthrough successors necessarily have
  // indices greater than RetryBBIdx, so we can safely hold
  // the destination lock throughout the traversal.
  //
  auto e_lck = ICFG[DstBB].template exclusive_access<MT>();

  return fallthru<bool>(
      b, RetryBBIdx,
      [&](bbprop_t &bbprop, basic_block_index_t TheBBIdx) -> bool {
        assert(TheBBIdx >= RetryBBIdx);
        assert(TheBBIdx > DstBBIdx);

        const bool inserted = do_add_edge(TheBBIdx);
        e_lck.unlock();

        if (inserted)
          on_insert(bbprop, TheBBIdx);

        return inserted;
      });
}

template <bool MT, bool MinSize>
static bool add_edge_fallthru(binary_base_t<MT, MinSize> &b,
                              basic_block_index_t SrcBBIdx,
                              basic_block_index_t DstBBIdx) {
  return add_edge_fallthru(b, SrcBBIdx, DstBBIdx,
                           [](bbprop_t &, basic_block_index_t) -> void {});
}

}
