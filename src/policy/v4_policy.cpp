// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/v4_policy.h>

#include <policy/policy.h>
#include <script/script.h>
#include <tinyformat.h>
#include <util/check.h>

#include <algorithm>
#include <map>
#include <numeric>
#include <vector>

namespace {
/** Number of Pay-to-Anchor (BIP 433) outputs in a transaction. */
unsigned int CountP2AOutputs(const CTransaction& tx)
{
    return static_cast<unsigned int>(std::count_if(tx.vout.cbegin(), tx.vout.cend(),
                         [](const CTxOut& out) { return out.scriptPubKey.IsPayToAnchor(); }));
}

/** Human-readable name for a role, for debug strings. */
const char* RoleName(V4Role role)
{
    switch (role) {
    case V4Role::INTERNAL_NODE: return "internal node";
    case V4Role::TERMINAL_LEAF: return "terminal leaf";
    case V4Role::TERMINAL_CHILD: return "terminal child";
    case V4Role::INVALID: return "invalid";
    }
    return "invalid";
}

/** Sum the virtual sizes of a v4 transaction's unconfirmed ancestor chain by walking up single
 *  parents, bounded by MAX_V4_CLUSTER_COUNT so a long chain of small transactions cannot undercount
 *  (a chain longer than the cluster cap is already rejected by the cluster-count limit). Correct for
 *  the strict-tree topology v4 enforces; under a reorg-induced non-tree it follows the first parent
 *  (Rule 9 tolerates such transient states). */
int64_t BranchAncestorVsize(const CTxMemPool& pool, const CTxMemPoolEntry& top_parent, int64_t self_vsize)
    EXCLUSIVE_LOCKS_REQUIRED(pool.cs)
{
    int64_t total{self_vsize};
    const CTxMemPoolEntry* cur{&top_parent};
    for (unsigned int i{0}; i < MAX_V4_CLUSTER_COUNT; ++i) {
        total += cur->GetTxSize();
        const auto parents{pool.GetParents(*cur)};
        if (parents.empty()) break;
        cur = &parents.front().get();
    }
    return total;
}
} // namespace

V4Role ClassifyV4Role(const CTransaction& tx, CAmount base_fee, CFeeRate dust_relay_feerate)
{
    const unsigned int p2a_count{CountP2AOutputs(tx)};
    const auto dust{GetDust(tx, dust_relay_feerate)};

    if (base_fee == 0 && p2a_count == 0 && dust.empty()) {
        return V4Role::INTERNAL_NODE;
    }
    // A terminal leaf is 0-fee with exactly one ephemeral P2A output and no other dust. Because an
    // ephemeral P2A anchor is itself the only dust output, that single dust must be the P2A.
    if (base_fee == 0 && p2a_count == 1 && dust.size() == 1 &&
        tx.vout[dust.front()].scriptPubKey.IsPayToAnchor()) {
        return V4Role::TERMINAL_LEAF;
    }
    if (base_fee > 0 && p2a_count == 0 && dust.empty()) {
        return V4Role::TERMINAL_CHILD;
    }
    return V4Role::INVALID;
}

std::optional<std::pair<std::string, CTransactionRef>> SingleV4Checks(
    const CTxMemPool& pool,
    const CTransactionRef& ptx,
    const std::vector<CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parents,
    const std::set<Txid>& direct_conflicts,
    int64_t vsize,
    CAmount base_fee,
    CFeeRate dust_relay_feerate,
    std::vector<CTxMemPool::txiter>& cap_evictions)
{
    AssertLockHeld(pool.cs);

    const bool is_v4{ptx->version == V4_VERSION};

    // Rule 0: bidirectional cluster isolation. Enforced for every tx, regardless of version.
    for (const auto& entry_ref : mempool_parents) {
        const bool parent_is_v4{entry_ref.get().GetTx().version == V4_VERSION};
        if (is_v4 != parent_is_v4) {
            return std::make_pair(strprintf("version=4 isolation: tx %s (wtxid=%s) cannot spend %s tx %s (wtxid=%s)",
                                            ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                                            parent_is_v4 ? "version=4" : "non-version=4",
                                            entry_ref.get().GetSharedTx()->GetHash().ToString(),
                                            entry_ref.get().GetSharedTx()->GetWitnessHash().ToString()),
                                  nullptr);
        }
    }

    // The remaining rules only constrain v4 transactions.
    if (!is_v4) return std::nullopt;

    // Rule: total role partition.
    const V4Role role{ClassifyV4Role(*ptx, base_fee, dust_relay_feerate)};
    if (role == V4Role::INVALID) {
        return std::make_pair(strprintf("version=4 tx %s (wtxid=%s) does not match any valid (fee, P2A, dust) role",
                                        ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString()),
                              nullptr);
    }

    // Rule: per-transaction size.
    if (vsize > MAX_V4_TX_VSIZE) {
        return std::make_pair(strprintf("version=4 tx %s (wtxid=%s) is too big: %u > %u virtual bytes",
                                        ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(), vsize, MAX_V4_TX_VSIZE),
                              nullptr);
    }

    // Rule: at most one unconfirmed parent.
    if (mempool_parents.size() > 1) {
        return std::make_pair(strprintf("version=4 tx %s (wtxid=%s) has too many unconfirmed parents",
                                        ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString()),
                              nullptr);
    }

    if (mempool_parents.size() == 1) {
        const CTxMemPoolEntry& parent{mempool_parents[0].get()};
        const V4Role parent_role{ClassifyV4Role(parent.GetTx(), parent.GetFee(), dust_relay_feerate)};

        // Rule: parent role must be compatible with this tx's role.
        // Internal nodes and leaves descend only from internal nodes; a child descends from a leaf
        // or directly from an internal node, but never from another child.
        const bool parent_ok{(role == V4Role::TERMINAL_CHILD)
                                 ? (parent_role == V4Role::TERMINAL_LEAF || parent_role == V4Role::INTERNAL_NODE)
                                 : (parent_role == V4Role::INTERNAL_NODE)};
        if (!parent_ok) {
            return std::make_pair(strprintf("version=4 %s %s (wtxid=%s) cannot spend %s parent %s (wtxid=%s)",
                                            RoleName(role), ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                                            RoleName(parent_role), parent.GetSharedTx()->GetHash().ToString(),
                                            parent.GetSharedTx()->GetWitnessHash().ToString()),
                                  nullptr);
        }

        // Rule: ancestor-chain weight cap for internal nodes and leaves.
        if (role != V4Role::TERMINAL_CHILD) {
            const int64_t branch_vsize{BranchAncestorVsize(pool, parent, vsize)};
            if (branch_vsize > MAX_V4_BRANCH_ANCESTOR_VSIZE) {
                return std::make_pair(strprintf("version=4 tx %s (wtxid=%s) ancestor chain too big: %u > %u virtual bytes",
                                                ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                                                branch_vsize, MAX_V4_BRANCH_ANCESTOR_VSIZE),
                                      nullptr);
            }
        }

        // Rule: a leaf seals at most one unconfirmed descendant (the terminal child). A child
        // attaching to a leaf that already has a descendant may trigger sibling eviction. Internal
        // nodes branch freely, so no descendant limit applies when the parent is an internal node.
        if (parent_role == V4Role::TERMINAL_LEAF) {
            CTxMemPool::setEntries descendants;
            auto parent_it{pool.CalculateDescendants(parent, descendants)};
            descendants.erase(parent_it);
            const bool child_will_be_replaced{!descendants.empty() &&
                std::any_of(descendants.cbegin(), descendants.cend(),
                            [&direct_conflicts](const CTxMemPool::txiter& child) {
                                return direct_conflicts.contains(child->GetTx().GetHash());
                            })};
            if (pool.GetDescendantCount(parent) + 1 > 2 && !child_will_be_replaced) {
                // The single existing descendant can be cleanly evicted only if it has exactly one
                // unconfirmed parent (this leaf). A reorg-induced second unconfirmed parent on it means
                // evicting it would orphan the other branch, so report without a sibling.
                const bool consider_sibling_eviction{pool.GetDescendantCount(parent) == 2 &&
                    pool.GetParents(**descendants.begin()).size() == 1};
                return std::make_pair(strprintf("version=4 leaf %s (wtxid=%s) would exceed descendant count limit",
                                                parent.GetSharedTx()->GetHash().ToString(),
                                                parent.GetSharedTx()->GetWitnessHash().ToString()),
                                      consider_sibling_eviction ? (*descendants.begin())->GetSharedTx() : nullptr);
            }
        }

        // Rule: cluster weight cap. The connected cluster the tx would join (its existing members
        // plus this tx) must stay within MAX_V4_CLUSTER_VSIZE. The native cluster count limit
        // already enforces MAX_V4_CLUSTER_COUNT. Multi-transaction package growth is additionally
        // bounded by the per-tx and branch-ancestor caps; whole-package cluster accounting is left
        // to the deferred two-path eviction work.
        const auto cluster{pool.GetCluster(parent.GetTx().GetHash())};
        // Transactions a direct-conflict RBF will remove (the conflicts and their descendants) are
        // leaving the cluster, so they do not count toward the post-replacement cluster size (nor are
        // they evicted again by the cap logic below).
        std::set<Txid> conflicted;
        for (const Txid& conflict : direct_conflicts) {
            if (const auto conflict_it{pool.GetIter(conflict)}) {
                CTxMemPool::setEntries desc;
                pool.CalculateDescendants(*conflict_it, desc);
                for (const auto& d : desc) conflicted.insert(d->GetTx().GetHash());
            }
        }
        int64_t cluster_vsize{vsize};
        for (const CTxMemPoolEntry* entry : cluster) {
            if (!conflicted.contains(entry->GetTx().GetHash())) cluster_vsize += entry->GetTxSize();
        }
        if (cluster_vsize > MAX_V4_CLUSTER_VSIZE) {
            // Rule 8. The shared ancestors (this tx's prefix) are never evicted.
            std::set<Txid> shared_ancestors{parent.GetTx().GetHash()};
            for (const auto& anc : pool.CalculateMemPoolAncestors(parent)) {
                shared_ancestors.insert(anc->GetTx().GetHash());
            }
            // Path 1: evict whole chunks from the cluster tail (lowest feerate first), keeping any
            // chunk that holds an ancestor of this transaction and protecting that chunk's ancestors,
            // until the cluster fits. GetCluster returns transactions in linearization (graph) order;
            // a maximal run of equal chunk-feerate transactions is treated as one eviction unit, so
            // every 0-fee leaf stays with its fee-paying child (they share a chunk) and no ephemeral
            // dust is stranded.
            std::set<Txid> protected_txids{shared_ancestors};
            int64_t remaining{cluster_vsize};
            size_t i{cluster.size()};
            const auto keep_and_protect{[&](size_t k) {
                // Keep this chunk and protect its ancestors, so a head-ward chunk that a surviving
                // transaction depends on is never evicted out from under it.
                protected_txids.insert(cluster[k]->GetTx().GetHash());
                for (const auto& anc : pool.CalculateMemPoolAncestors(*cluster[k])) {
                    protected_txids.insert(anc->GetTx().GetHash());
                }
            }};
            while (i > 0 && remaining > MAX_V4_CLUSTER_VSIZE) {
                // Extent [j, i) of the tail run: a maximal run with equal chunk feerate.
                const auto unit_feerate{pool.GetMainChunkFeerate(*cluster[i - 1])};
                size_t j{i};
                while (j > 0 && pool.GetMainChunkFeerate(*cluster[j - 1]) == unit_feerate) --j;
                // Partition the run into connected components, so unrelated sibling branches that only
                // happen to share a feerate are kept or evicted independently (and a 0-fee leaf always
                // stays glued to its fee-paying child, which shares an in-run edge with it).
                const size_t n{i - j};
                std::vector<size_t> uf(n);
                std::iota(uf.begin(), uf.end(), 0u);
                auto find{[&](size_t x) { while (uf[x] != x) { uf[x] = uf[uf[x]]; x = uf[x]; } return x; }};
                std::map<Txid, size_t> pos;
                for (size_t k{j}; k < i; ++k) pos.emplace(cluster[k]->GetTx().GetHash(), k - j);
                for (size_t k{j}; k < i; ++k) {
                    for (const auto& par : pool.GetParents(*cluster[k])) {
                        if (const auto it{pos.find(par.get().GetTx().GetHash())}; it != pos.end()) {
                            uf[find(k - j)] = find(it->second);
                        }
                    }
                }
                std::map<size_t, std::vector<size_t>> components; // root -> cluster indices (ascending)
                for (size_t k{j}; k < i; ++k) components[find(k - j)].push_back(k);
                // Evict components tail-first (by highest cluster index) until the cluster fits; keep any
                // that is ancestor-protected, and keep the rest once we already fit.
                std::vector<const std::vector<size_t>*> ordered;
                for (const auto& [root, idxs] : components) ordered.push_back(&idxs);
                std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) { return a->back() > b->back(); });
                for (const auto* comp : ordered) {
                    const bool comp_protected{std::any_of(comp->begin(), comp->end(),
                        [&](size_t k) { return protected_txids.contains(cluster[k]->GetTx().GetHash()); })};
                    if (comp_protected || remaining <= MAX_V4_CLUSTER_VSIZE) {
                        for (size_t k : *comp) keep_and_protect(k);
                    } else {
                        for (size_t k : *comp) {
                            const Txid& h{cluster[k]->GetTx().GetHash()};
                            if (conflicted.contains(h)) continue;
                            cap_evictions.push_back(pool.GetIter(h).value());
                            remaining -= cluster[k]->GetTxSize();
                        }
                    }
                }
                i = j;
            }
            // Path 2: when only ancestor-touching chunks remain (e.g. an indivisible umbrella fused
            // with the shared root), Path 1 cannot bring the cluster under the cap. Fall back to
            // evicting every non-ancestor member. If even the retained prefix plus this transaction
            // does not fit, clear the eviction set so the caller rejects rather than admitting an
            // over-cap cluster.
            if (remaining > MAX_V4_CLUSTER_VSIZE) {
                cap_evictions.clear();
                int64_t kept{vsize};
                for (const CTxMemPoolEntry* entry : cluster) {
                    const Txid& h{entry->GetTx().GetHash()};
                    if (conflicted.contains(h)) continue;
                    if (shared_ancestors.contains(h)) {
                        kept += entry->GetTxSize();
                    } else {
                        cap_evictions.push_back(pool.GetIter(h).value());
                    }
                }
                if (kept > MAX_V4_CLUSTER_VSIZE) cap_evictions.clear();
            }
            return std::make_pair(strprintf("version=4 tx %s (wtxid=%s) would exceed cluster size limit: %u > %u virtual bytes",
                                            ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                                            cluster_vsize, MAX_V4_CLUSTER_VSIZE),
                                  nullptr);
        }
    }

    return std::nullopt;
}

std::optional<std::string> PackageV4BranchAncestorCheck(
    const CTxMemPool& pool,
    const Package& package,
    const std::map<Txid, CAmount>& package_base_fees,
    const std::map<Txid, int64_t>& package_vsizes,
    const std::map<Txid, CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parent_of,
    CFeeRate dust_relay_feerate)
{
    AssertLockHeld(pool.cs);

    // Index package transactions by txid so the ancestor walk can follow in-package parents.
    std::map<Txid, const CTransactionRef*> by_txid;
    for (const auto& tx : package) by_txid.emplace(tx->GetHash(), &tx);

    const auto base_fee_of{[&](const Txid& txid) {
        const auto it{package_base_fees.find(txid)};
        return it != package_base_fees.end() ? it->second : CAmount{0};
    }};

    for (const auto& tx : package) {
        if (tx->version != V4_VERSION) continue;
        // Only internal nodes and terminal leaves carry the ancestor-chain cap.
        const V4Role role{ClassifyV4Role(*tx, base_fee_of(tx->GetHash()), dust_relay_feerate)};
        if (role != V4Role::INTERNAL_NODE && role != V4Role::TERMINAL_LEAF) continue;

        int64_t branch_vsize{0};
        const CTransactionRef* cur{&tx};
        std::set<Txid> seen;
        while (cur != nullptr && seen.insert((*cur)->GetHash()).second) {
            const Txid cur_txid{(*cur)->GetHash()};
            const auto vit{package_vsizes.find(cur_txid)};
            branch_vsize += vit != package_vsizes.end() ? vit->second : 0;

            // Find cur's single unconfirmed parent: in-package first, then in-mempool.
            const CTransactionRef* in_package_parent{nullptr};
            for (const auto& input : (*cur)->vin) {
                const auto pit{by_txid.find(input.prevout.hash)};
                if (pit != by_txid.end()) { in_package_parent = pit->second; break; }
            }
            if (in_package_parent != nullptr) {
                cur = in_package_parent;
                continue;
            }
            const auto mit{mempool_parent_of.find(cur_txid)};
            if (mit != mempool_parent_of.end()) {
                branch_vsize += BranchAncestorVsize(pool, mit->second.get(), /*self_vsize=*/0);
            }
            break;
        }

        if (branch_vsize > MAX_V4_BRANCH_ANCESTOR_VSIZE) {
            return strprintf("version=4 tx %s (wtxid=%s) ancestor chain too big: %u > %u virtual bytes",
                             tx->GetHash().ToString(), tx->GetWitnessHash().ToString(),
                             branch_vsize, MAX_V4_BRANCH_ANCESTOR_VSIZE);
        }
    }
    return std::nullopt;
}

std::optional<std::string> PackageV4Checks(
    const CTxMemPool& pool,
    const CTransactionRef& ptx,
    int64_t vsize,
    CAmount base_fee,
    const Package& package,
    const std::vector<CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parents,
    const std::map<Txid, CAmount>& package_base_fees,
    CFeeRate dust_relay_feerate)
{
    AssertLockHeld(pool.cs);

    // Collect in-package parents of ptx.
    std::set<Txid> possible_parents;
    for (const auto& input : ptx->vin) possible_parents.insert(input.prevout.hash);
    std::vector<const CTransactionRef*> in_package_parents;
    for (const auto& tx : package) {
        if (&(*tx) == &(*ptx)) break; // package is sorted; parents precede ptx
        if (possible_parents.contains(tx->GetHash())) in_package_parents.push_back(&tx);
    }

    const bool is_v4{ptx->version == V4_VERSION};

    // Rule 0: bidirectional isolation across in-package parents (mempool parents handled in SingleV4Checks).
    for (const CTransactionRef* parent : in_package_parents) {
        const bool parent_is_v4{(*parent)->version == V4_VERSION};
        if (is_v4 != parent_is_v4) {
            return strprintf("version=4 isolation: tx %s (wtxid=%s) cannot spend %s package tx %s (wtxid=%s)",
                             ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                             parent_is_v4 ? "version=4" : "non-version=4",
                             (*parent)->GetHash().ToString(), (*parent)->GetWitnessHash().ToString());
        }
    }

    if (!is_v4) return std::nullopt;

    const V4Role role{ClassifyV4Role(*ptx, base_fee, dust_relay_feerate)};
    if (role == V4Role::INVALID) {
        return strprintf("version=4 tx %s (wtxid=%s) does not match any valid (fee, P2A, dust) role",
                         ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString());
    }
    if (vsize > MAX_V4_TX_VSIZE) {
        return strprintf("version=4 tx %s (wtxid=%s) is too big: %u > %u virtual bytes",
                         ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(), vsize, MAX_V4_TX_VSIZE);
    }

    // Rule: at most one unconfirmed parent across mempool and package.
    if (mempool_parents.size() + in_package_parents.size() > 1) {
        return strprintf("version=4 tx %s (wtxid=%s) has too many unconfirmed parents",
                         ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString());
    }

    // Determine the single unconfirmed parent's role and txid (mempool or package).
    if (mempool_parents.size() + in_package_parents.size() == 1) {
        V4Role parent_role;
        Txid parent_txid;
        Wtxid parent_wtxid;
        if (mempool_parents.size() == 1) {
            const CTxMemPoolEntry& parent{mempool_parents[0].get()};
            parent_role = ClassifyV4Role(parent.GetTx(), parent.GetFee(), dust_relay_feerate);
            parent_txid = parent.GetTx().GetHash();
            parent_wtxid = parent.GetTx().GetWitnessHash();
        } else {
            const CTransactionRef& parent{*in_package_parents.front()};
            // Classify the in-package parent using its own computed base fee so that a fee-paying
            // terminal child used as a parent (a child-of-child violation) is caught here rather than
            // slipping through as a misclassified internal node.
            const auto fee_it{package_base_fees.find(parent->GetHash())};
            const CAmount parent_base_fee{fee_it != package_base_fees.end() ? fee_it->second : 0};
            parent_role = ClassifyV4Role(*parent, parent_base_fee, dust_relay_feerate);
            parent_txid = parent->GetHash();
            parent_wtxid = parent->GetWitnessHash();
        }

        const bool parent_ok{(role == V4Role::TERMINAL_CHILD)
                                 ? (parent_role == V4Role::TERMINAL_LEAF || parent_role == V4Role::INTERNAL_NODE)
                                 : (parent_role == V4Role::INTERNAL_NODE)};
        if (!parent_ok) {
            return strprintf("version=4 %s tx %s (wtxid=%s) cannot spend %s parent %s (wtxid=%s)",
                             RoleName(role), ptx->GetHash().ToString(), ptx->GetWitnessHash().ToString(),
                             RoleName(parent_role), parent_txid.ToString(), parent_wtxid.ToString());
        }

        // Rule: a leaf parent seals at most one descendant. Fail if another package tx also spends the
        // leaf parent. Unlike TRUC, a v4 tx may have both a parent and an in-package child (chains are
        // bounded by the branch-ancestor weight cap, not an ancestor count of two).
        if (parent_role == V4Role::TERMINAL_LEAF) {
            for (const auto& package_tx : package) {
                if (&(*package_tx) == &(*ptx)) continue;
                for (const auto& input : package_tx->vin) {
                    if (input.prevout.hash == parent_txid) {
                        return strprintf("version=4 leaf %s (wtxid=%s) would exceed descendant count limit",
                                         parent_txid.ToString(), parent_wtxid.ToString());
                    }
                }
            }
        }
    }

    return std::nullopt;
}
