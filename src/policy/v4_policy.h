// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_V4_POLICY_H
#define BITCOIN_POLICY_V4_POLICY_H

#include <consensus/amount.h>
#include <policy/feerate.h>
#include <policy/packages.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <txmempool.h>

#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

// This module enforces the bounded-tree relay policy for nVersion=4 transactions.
// A transaction with version=4 is classified by (fee, P2A, dust) into one of three
// roles (the role itself is stateless; the topology and cluster checks around it are
// not) and isolated from clusters containing other versions, so that
// pre-signed transaction trees can be relayed and confirmed with a single fee-paying
// child while worst-case pinning stays bounded by a hard cluster weight cap.
inline constexpr decltype(CTransaction::version) V4_VERSION{4};

/** Maximum sigop-adjusted virtual size of any single v4 transaction (node, leaf, or child). */
inline constexpr int64_t MAX_V4_TX_VSIZE{1000};
/** Maximum sigop-adjusted virtual size of a v4 transaction's unconfirmed ancestor chain (itself included). */
inline constexpr int64_t MAX_V4_BRANCH_ANCESTOR_VSIZE{4000};
/** Maximum number of transactions in one relayed chain (N1..Nk, C). Enforced by the P2P layer. */
inline constexpr unsigned int MAX_V4_CHAIN_LEN{16};
/** Hard cap on the total virtual size of a connected mempool cluster containing a v4 transaction. */
inline constexpr int64_t MAX_V4_CLUSTER_VSIZE{16000};
/** Hard cap on the transaction count of a connected mempool cluster containing a v4 transaction.
 *  Matches the native cluster count limit, which already enforces it. */
inline constexpr unsigned int MAX_V4_CLUSTER_COUNT{64};
static_assert(MAX_V4_CLUSTER_COUNT <= DEFAULT_CLUSTER_LIMIT);
static_assert(MAX_V4_CLUSTER_VSIZE <= DEFAULT_CLUSTER_SIZE_LIMIT_KVB * 1000);

/** The role of a v4 transaction, determined solely from (fee, P2A output count, dust). */
enum class V4Role {
    /** fee == 0, no P2A, no dust: a connectable 0-fee internal tree node. */
    INTERNAL_NODE,
    /** fee == 0, exactly one ephemeral P2A output, no other dust: seals the bottom of a branch. */
    TERMINAL_LEAF,
    /** fee > 0, no P2A, no dust: the single fee-paying child of a branch. */
    TERMINAL_CHILD,
    /** Any other (fee, P2A, dust) combination; non-standard for v4. */
    INVALID,
};

/** Classify a v4 transaction into its role from its base fee and output shape.
 *  base_fee is the transaction's own fee (not prioritisation-adjusted), so a role is a
 *  structural property independent of PrioritiseTransaction. */
V4Role ClassifyV4Role(const CTransaction& tx, CAmount base_fee, CFeeRate dust_relay_feerate);

/** Single-transaction v4 checks, mirroring SingleTRUCChecks. Must be called for every transaction,
 *  even if not v4, so that bidirectional isolation (Rule 0) is enforced from both directions.
 *
 * Enforces:
 * 1. Bidirectional cluster isolation: a v4 tx has only v4 unconfirmed parents, and a non-v4 tx has
 *    no v4 unconfirmed parents.
 * 2. Total role partition: a v4 tx matches exactly one of INTERNAL_NODE, TERMINAL_LEAF, TERMINAL_CHILD.
 * 3. Per-tx size: vsize <= MAX_V4_TX_VSIZE.
 * 4. Topology: at most one unconfirmed parent, with a role compatible with this tx's role; the
 *    unconfirmed ancestor chain of an internal node or leaf is within MAX_V4_BRANCH_ANCESTOR_VSIZE;
 *    a child attaching to a leaf respects the leaf's single-descendant seal (sibling eviction).
 * 5. Cluster cap: the connected cluster the tx would join stays within MAX_V4_CLUSTER_VSIZE.
 *
 * On a cluster-size violation, cap_evictions is filled with the cluster's non-ancestor members
 * (Rule 8 Path 2); the caller applies them as replacements only if replacement is allowed and the
 * feerate-diagram check confirms the result dominates, otherwise the returned error is used.
 *
 * @returns
 * - std::nullopt if all v4 checks pass (or the tx is not v4 and has no v4 parents);
 * - {debug string, sibling} if a child would be the second descendant of a leaf and the sibling may
 *   be considered for eviction under replacement rules;
 * - {debug string, nullptr} on any other v4 violation (with cap_evictions set for a cluster-cap one).
 */
std::optional<std::pair<std::string, CTransactionRef>> SingleV4Checks(
    const CTxMemPool& pool,
    const CTransactionRef& ptx,
    const std::vector<CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parents,
    const std::set<Txid>& direct_conflicts,
    int64_t vsize,
    CAmount base_fee,
    CFeeRate dust_relay_feerate,
    std::vector<CTxMemPool::txiter>& cap_evictions) EXCLUSIVE_LOCKS_REQUIRED(pool.cs);

/** Package v4 checks, mirroring PackageTRUCChecks. Must be called for every transaction submitted
 *  within a package, even if not v4, to enforce isolation and topology across in-package parents.
 *
 * @returns debug string if a v4 rule is violated, std::nullopt otherwise. */
/** Whole-package ancestor-chain check: returns an error if any v4 internal node or terminal leaf in
 *  the package has a combined (in-package + in-mempool) unconfirmed ancestor chain exceeding
 *  MAX_V4_BRANCH_ANCESTOR_VSIZE. Run once over the whole package, since a transaction's in-package
 *  ancestors are not visible to the per-transaction SingleV4Checks/PackageV4Checks.
 *
 * @param[in] package_vsizes      Map from each package tx's txid to its sigop-adjusted vsize.
 * @param[in] mempool_parent_of   Map from a package tx's txid to its single in-mempool parent, if any.
 */
std::optional<std::string> PackageV4BranchAncestorCheck(
    const CTxMemPool& pool,
    const Package& package,
    const std::map<Txid, CAmount>& package_base_fees,
    const std::map<Txid, int64_t>& package_vsizes,
    const std::map<Txid, CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parent_of,
    CFeeRate dust_relay_feerate) EXCLUSIVE_LOCKS_REQUIRED(pool.cs);

std::optional<std::string> PackageV4Checks(
    const CTxMemPool& pool,
    const CTransactionRef& ptx,
    int64_t vsize,
    CAmount base_fee,
    const Package& package,
    const std::vector<CTxMemPoolEntry::CTxMemPoolEntryRef>& mempool_parents,
    const std::map<Txid, CAmount>& package_base_fees,
    CFeeRate dust_relay_feerate) EXCLUSIVE_LOCKS_REQUIRED(pool.cs);

#endif // BITCOIN_POLICY_V4_POLICY_H
