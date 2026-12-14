// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_PKGRELAY_H
#define BITCOIN_NODE_PKGRELAY_H

#include <common/bloom.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <primitives/transaction_identifier.h>
#include <protocol.h>
#include <sync.h>
#include <txmempool.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

class CTxMemPoolEntry;

namespace node {
/** Maximum number of transactions a TxChainFallback holds. */
inline constexpr size_t MAX_PKG_FALLBACK{1000};

/** Return the linear chain (N1, ..., Nk, C) to announce this transaction with to a chain relay peer,
 *  or nullopt to announce it on its own. A transaction heads a chain if
 *  tracing its unconfirmed parents up yields a unique linear chain (each transaction has exactly one
 *  unconfirmed parent until a root with none), of 2..MAX_TXCHAIN_LEN transactions weighing at most
 *  MAX_TXCHAIN_VSIZE together, whose isolated-chain linearization has every chunk paying the peer's
 *  feefilter. Transactions are returned ancestors-first, child last. */
std::optional<std::vector<const CTxMemPoolEntry*>> GetTxChainToAnnounce(const CTxMemPool& pool, const CTxMemPoolEntry& child, const CFeeRate& filterrate)
    EXCLUSIVE_LOCKS_REQUIRED(pool.cs);

/** Key recording in a peer's known filter that we announced a chain to it. Prefixed distinctly from
 *  AnnouncedPackageKey so a package and a chain never share a key. */
std::array<unsigned char, 33> AnnouncedTxChainKey(const TxChainInv& chain);

/** What to announce to a peer. */
struct InventoryToSend {
    /** Linear chains, with txchaininv. */
    std::vector<TxChainInv> chains;
    /** Transactions on their own, with inv. */
    std::vector<CTransactionRef> txs;
};

/** Decide how to announce mempool transactions, given best first (see
 *  CTxMemPool::ExtractBestByMiningScoreWithTopology), to a peer:
 *  - If the peer relays chains, a transaction heading a chain (see GetTxChainToAnnounce) is announced in
 *    a txchaininv, unless the peer knows the child or the chain. Its ancestors are then not announced on
 *    their own.
 *  - Other transactions are announced on their own if they pay the peer's feefilter. Whether the peer
 *    knows them is left to the caller.
 *  - Then the transactions in `fallback` (see TxChainFallback) that are in the mempool and pay the
 *    feefilter, on their own and without chaining them.
 *  `known` holds what the peer knows: wtxids, and AnnouncedTxChainKey of the chains we announced to it. */
InventoryToSend SelectInventory(const CTxMemPool& pool, const std::vector<CTxMemPool::txiter>& txs,
                                const std::vector<Wtxid>& fallback, const CFeeRate& filterrate,
                                bool txchainrelay, const CRollingBloomFilter& known)
    EXCLUSIVE_LOCKS_REQUIRED(pool.cs);

/** Transactions to announce to a peer on their own, because it asked for a chain with them that we
 *  could not serve any more. We may have announced them only in that chain (see SelectInventory), and
 *  the peer would not hear of them from us otherwise. Announcing them standalone also means they are
 *  "never re-chained": an adversary cannot keep ancestors trapped by replacing the child before each
 *  gettxchain. */
class TxChainFallback
{
    std::vector<Wtxid> m_wtxids;

public:
    /** If we announced the chain to the peer (see AnnouncedTxChainKey), queue its members that a getdata
     *  would get (in the mempool since before `last_inv_sequence`) and that are not known to the peer,
     *  each once, up to MAX_PKG_FALLBACK. */
    void Add(const TxChainInv& chain, const CTxMemPool& pool, const CRollingBloomFilter& known, uint64_t last_inv_sequence);
    /** The queued transactions, leaving none queued and no memory allocated. */
    std::vector<Wtxid> Take() { return std::exchange(m_wtxids, {}); }
    bool empty() const { return m_wtxids.empty(); }
    size_t size() const { return m_wtxids.size(); }
};
} // namespace node

#endif // BITCOIN_NODE_PKGRELAY_H
