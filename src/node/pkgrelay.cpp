// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/pkgrelay.h>

#include <kernel/mempool_entry.h>
#include <policy/packages.h>
#include <util/feefrac.h>

#include <algorithm>
#include <optional>
#include <set>

namespace node {
std::optional<std::vector<const CTxMemPoolEntry*>> GetTxChainToAnnounce(const CTxMemPool& pool, const CTxMemPoolEntry& child, const CFeeRate& filterrate)
{
    // Trace the unique linear chain of unconfirmed parents up from the child.
    std::vector<const CTxMemPoolEntry*> chain{&child};
    const CTxMemPoolEntry* cur{&child};
    while (true) {
        const auto parents{pool.GetParents(*cur)};
        if (parents.empty()) break;                    // cur is the root N_1
        if (parents.size() != 1) return std::nullopt;  // not a linear chain
        cur = &parents.front().get();
        chain.push_back(cur);
        if (chain.size() > MAX_TXCHAIN_LEN) return std::nullopt;
    }
    if (chain.size() < MIN_TXCHAIN_LEN) return std::nullopt; // no unconfirmed parent: announce on its own
    std::reverse(chain.begin(), chain.end());             // ancestors-first: [N_1, ..., N_k, C]

    int64_t total_vsize{0};
    for (const auto* e : chain) total_vsize += e->GetTxSize();
    if (total_vsize > MAX_TXCHAIN_VSIZE) return std::nullopt;

    // The isolated chain's linearization must have every chunk paying the peer's feefilter. Build
    // chunks ancestors-first, merging a later chunk into the earlier one whenever it does not lower
    // the feerate (so a fee-paying child lifts its 0-fee ancestors into one chunk), then require the
    // lowest chunk to pay. This rejects a low-feerate child that would split into a tail chunk the
    // peer rejects, which would otherwise poison the chain's reject cache.
    std::vector<FeeFrac> chunks;
    for (const auto* e : chain) {
        chunks.emplace_back(e->GetFee(), e->GetTxSize());
        while (chunks.size() >= 2 && !(ByRatio{chunks.back()} < ByRatio{chunks[chunks.size() - 2]})) {
            chunks[chunks.size() - 2] += chunks.back();
            chunks.pop_back();
        }
    }
    for (const auto& chunk : chunks) {
        if (chunk.fee < filterrate.GetFee(chunk.size)) return std::nullopt;
    }
    return chain;
}

std::array<unsigned char, 33> AnnouncedTxChainKey(const TxChainInv& chain)
{
    std::array<unsigned char, 33> key{'c'};
    const uint256 id{chain.GetId().ToUint256()};
    std::copy(id.begin(), id.end(), key.begin() + 1);
    return key;
}

InventoryToSend SelectInventory(const CTxMemPool& pool, const std::vector<CTxMemPool::txiter>& txs,
                                const std::vector<Wtxid>& fallback, const CFeeRate& filterrate,
                                bool txchainrelay, const CRollingBloomFilter& known)
{
    InventoryToSend res;
    res.txs.reserve(txs.size() + fallback.size());
    // Ancestors announced inside a chain, not to be announced on their own.
    std::set<Wtxid> covered;
    for (const auto& txiter : txs) {
        if (txchainrelay) {
            if (const auto chain{GetTxChainToAnnounce(pool, *txiter, filterrate)}) {
                TxChainInv inv;
                inv.wtxids.reserve(chain->size());
                for (const auto* e : *chain) inv.wtxids.push_back(e->GetTx().GetWitnessHash());
                // The chain id is known if we announced it before and the child is relayed again.
                if (!known.contains(inv.wtxids.back().ToUint256()) && !known.contains(AnnouncedTxChainKey(inv))) {
                    // Every ancestor is covered by the chain announcement.
                    for (size_t i{0}; i + 1 < inv.wtxids.size(); ++i) covered.insert(inv.wtxids[i]);
                    res.chains.push_back(std::move(inv));
                }
                continue;
            }
        }
        if (txiter->GetFee() < filterrate.GetFee(txiter->GetTxSize())) {
            continue; // higher feerate CPFP txs may follow, so just skip, don't stop
        }
        res.txs.push_back(txiter->GetSharedTx());
    }
    // A fallback member (a survivor of a chain we could not serve) is normally announced on its own.
    // But a 0-fee middle node left behind by a confirmed prefix pays below the feefilter, so announce
    // the strictly shorter chain it now heads (e.g. [N2, C] after N1 confirmed) when that chain's id is
    // not already known. Anti-loop: the failed chain's id is in `known`, so only a strictly shorter new
    // chain is announced, once.
    for (const Wtxid& wtxid : fallback) {
        if (covered.contains(wtxid)) continue;
        const auto txiter{pool.GetIter(wtxid)};
        if (!txiter) continue;
        if (txchainrelay) {
            if (const auto chain{GetTxChainToAnnounce(pool, **txiter, filterrate)}) {
                TxChainInv inv;
                inv.wtxids.reserve(chain->size());
                for (const auto* e : *chain) inv.wtxids.push_back(e->GetTx().GetWitnessHash());
                if (!known.contains(inv.wtxids.back().ToUint256()) && !known.contains(AnnouncedTxChainKey(inv))) {
                    for (size_t i{0}; i + 1 < inv.wtxids.size(); ++i) covered.insert(inv.wtxids[i]);
                    res.chains.push_back(std::move(inv));
                    continue;
                }
            }
        }
        if ((*txiter)->GetFee() < filterrate.GetFee((*txiter)->GetTxSize())) continue;
        res.txs.push_back((*txiter)->GetSharedTx());
    }
    std::erase_if(res.txs, [&](const auto& tx) { return covered.contains(tx->GetWitnessHash()); });
    return res;
}

void TxChainFallback::Add(const TxChainInv& chain, const CTxMemPool& pool, const CRollingBloomFilter& known, uint64_t last_inv_sequence)
{
    // Only for a chain we announced: otherwise a gettxchain would get transactions announced that a
    // getdata would not get. The peer cannot write this key (see AnnouncedTxChainKey), but it can find a
    // false positive, so also check what a getdata would get.
    if (!known.contains(AnnouncedTxChainKey(chain))) return;
    for (const Wtxid& wtxid : chain.wtxids) {
        if (m_wtxids.size() >= MAX_PKG_FALLBACK) return;
        if (!pool.info_for_relay(wtxid, last_inv_sequence).tx || known.contains(wtxid.ToUint256()) || std::ranges::find(m_wtxids, wtxid) != m_wtxids.end()) continue;
        m_wtxids.push_back(wtxid);
    }
}
} // namespace node
