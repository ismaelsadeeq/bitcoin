// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/bloom.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <node/pkgrelay.h>
#include <policy/feerate.h>
#include <policy/packages.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <sync.h>
#include <test/util/setup_common.h>
#include <test/util/txmempool.h>
#include <txmempool.h>
#include <util/check.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <optional>
#include <set>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
struct PkgRelaySetup : TestChain100Setup {
    CTxMemPool& pool{*Assert(m_node.mempool)};

    COutPoint Confirmed() { return COutPoint{Txid::FromUint256(m_rng.rand256()), 0}; }

    CTransactionRef Add(const std::vector<COutPoint>& prevouts, CAmount fee, size_t outputs = 1, uint64_t sequence = 0)
    {
        CMutableTransaction mtx;
        for (const auto& prevout : prevouts) mtx.vin.emplace_back(prevout);
        for (size_t i{0}; i < outputs; ++i) mtx.vout.emplace_back(CENT, CScript{} << OP_TRUE);
        const auto tx{MakeTransactionRef(mtx)};
        TryAddToMempool(pool, TestMemPoolEntryHelper{}.Fee(fee).Sequence(sequence).FromTx(tx));
        return tx;
    }

    //! The wtxids of the chain this transaction heads (ancestors-first, child last), or nullopt.
    std::optional<std::vector<Wtxid>> ChainToAnnounce(const CTransactionRef& tx, const CFeeRate& filterrate)
    {
        LOCK(pool.cs);
        const auto* entry{pool.GetEntry(tx->GetHash())};
        if (!entry) return std::nullopt;
        const auto chain{node::GetTxChainToAnnounce(pool, *entry, filterrate)};
        if (!chain) return std::nullopt;
        std::vector<Wtxid> wtxids;
        for (const auto* e : *chain) wtxids.push_back(e->GetTx().GetWitnessHash());
        return wtxids;
    }
};

std::set<Wtxid> Wtxids(const std::vector<CTransactionRef>& txs)
{
    std::set<Wtxid> res;
    for (const auto& tx : txs) res.insert(tx->GetWitnessHash());
    return res;
}

std::vector<Wtxid> WtxVec(const std::vector<CTransactionRef>& txs)
{
    std::vector<Wtxid> res;
    for (const auto& tx : txs) res.push_back(tx->GetWitnessHash());
    return res;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pkgrelay_tests, PkgRelaySetup)

BOOST_AUTO_TEST_CASE(chain_to_announce)
{
    const CFeeRate filterrate{1000};

    // A child with a single unconfirmed parent heads a length-2 chain, traced ancestors-first.
    const auto parent{Add({Confirmed()}, 1000, /*outputs=*/2)};
    const auto child{Add({{parent->GetHash(), 0}}, 1000)};
    BOOST_CHECK(ChainToAnnounce(child, filterrate) == WtxVec({parent, child}));
    // A root with no unconfirmed parent heads no chain on its own.
    BOOST_CHECK(!ChainToAnnounce(parent, filterrate));

    // Branching is allowed: a sibling on the parent's other output heads its own chain, and does not
    // break the first child's (the trace follows ancestors, not descendants).
    const auto sibling{Add({{parent->GetHash(), 1}}, 1000)};
    BOOST_CHECK(ChainToAnnounce(child, filterrate) == WtxVec({parent, child}));
    BOOST_CHECK(ChainToAnnounce(sibling, filterrate) == WtxVec({parent, sibling}));

    // A transaction with two unconfirmed parents is not a linear chain.
    const auto parent_a{Add({Confirmed()}, 1000)};
    const auto parent_b{Add({Confirmed()}, 1000)};
    BOOST_CHECK(!ChainToAnnounce(Add({{parent_a->GetHash(), 0}, {parent_b->GetHash(), 0}}, 1000), filterrate));

    // The chain's isolated chunk feerate must pay the feefilter: a 0-fee parent paid by a cheap child
    // is announced only at a low enough filter.
    const auto free_parent{Add({Confirmed()}, 0)};
    const auto cheap_child{Add({{free_parent->GetHash(), 0}}, 10)};
    BOOST_CHECK(!ChainToAnnounce(cheap_child, filterrate));
    BOOST_CHECK(ChainToAnnounce(cheap_child, CFeeRate{0}) == WtxVec({free_parent, cheap_child}));
}

BOOST_AUTO_TEST_CASE(chain_to_announce_vsize)
{
    // A chain is announceable only if its members weigh at most MAX_TXCHAIN_VSIZE together. (Feerate is
    // not the gate here, so a zero filter is used.)
    const auto padded{[&](const std::vector<COutPoint>& prevouts, size_t script_size, CAmount fee) {
        CMutableTransaction mtx;
        for (const auto& prevout : prevouts) mtx.vin.emplace_back(prevout);
        const std::vector<unsigned char> script(script_size, OP_TRUE);
        mtx.vout.emplace_back(CENT, CScript(script.begin(), script.end()));
        const auto tx{MakeTransactionRef(mtx)};
        TryAddToMempool(pool, TestMemPoolEntryHelper{}.Fee(fee).FromTx(tx));
        return tx;
    }};

    // Within the limit: a ~12,000 vB chain is announced.
    const auto parent{padded({Confirmed()}, MAX_TXCHAIN_VSIZE / 3, 0)};
    const auto child{padded({{parent->GetHash(), 0}}, MAX_TXCHAIN_VSIZE / 3, 20'000)};
    BOOST_CHECK(ChainToAnnounce(child, CFeeRate{0}) == WtxVec({parent, child}));

    // Over the limit: a child padded past MAX_TXCHAIN_VSIZE heads no chain.
    const auto big_parent{padded({Confirmed()}, MAX_TXCHAIN_VSIZE / 8, 0)};
    const auto big_child{padded({{big_parent->GetHash(), 0}}, MAX_TXCHAIN_VSIZE, 20'000)};
    BOOST_CHECK(!ChainToAnnounce(big_child, CFeeRate{0}));
}

BOOST_AUTO_TEST_CASE(select_inventory_chain)
{
    const CFeeRate filterrate{1000};
    // A 3-transaction linear chain of 0-fee ancestors paid for by the terminal child.
    const auto g{Add({Confirmed()}, 0)};
    const auto n{Add({{g->GetHash(), 0}}, 0)};
    const auto c{Add({{n->GetHash(), 0}}, 10000)};
    const TxChainInv expected{{g->GetWitnessHash(), n->GetWitnessHash(), c->GetWitnessHash()}};
    CRollingBloomFilter known{1000, 0.000001};

    const auto select{[&](bool txchainrelay) {
        LOCK(pool.cs);
        std::vector<Wtxid> wtxids{g->GetWitnessHash(), n->GetWitnessHash(), c->GetWitnessHash()};
        const auto txiters{pool.ExtractBestByMiningScoreWithTopology(wtxids, wtxids.size())};
        return node::SelectInventory(pool, txiters, /*fallback=*/{}, filterrate, txchainrelay, known);
    }};

    // To a chain relay peer, the child's whole chain is announced ancestors-first, and the ancestors
    // are not announced on their own.
    auto inv{select(/*txchainrelay=*/true)};
    BOOST_REQUIRE_EQUAL(inv.chains.size(), 1U);
    BOOST_CHECK(inv.chains[0].wtxids == expected.wtxids);
    BOOST_CHECK(inv.chains[0].GetId() == expected.GetId());
    BOOST_CHECK(inv.txs.empty());

    // Without chain relay, only transactions that pay the feefilter are announced (0-fee ancestors skipped).
    inv = select(/*txchainrelay=*/false);
    BOOST_CHECK(inv.chains.empty());
    BOOST_CHECK(Wtxids(inv.txs) == std::set{c->GetWitnessHash()});

    // The chain is not announced if the peer knows the child, or the chain because we announced it before.
    const uint256 child_key{c->GetWitnessHash().ToUint256()};
    const auto chain_key{node::AnnouncedTxChainKey(expected)};
    for (const std::span<const unsigned char> key : {std::span<const unsigned char>{child_key}, std::span<const unsigned char>{chain_key}}) {
        known.reset();
        known.insert(key);
        inv = select(/*txchainrelay=*/true);
        BOOST_CHECK(inv.chains.empty());
    }
}

BOOST_AUTO_TEST_CASE(txchain_fallback)
{
    const auto parent{Add({Confirmed()}, 1000)};
    const auto child{Add({{parent->GetHash(), 0}}, 1000)};
    const auto standalone{Add({Confirmed()}, 1000)};
    const Wtxid missing{Wtxid::FromUint256(m_rng.rand256())};
    CRollingBloomFilter known{1000, 0.000001};
    node::TxChainFallback fallback;
    const uint64_t last_inv{1};
    const auto announce{[&](const TxChainInv& chain) { known.insert(node::AnnouncedTxChainKey(chain)); return chain; }};

    // Nothing is queued for a chain we did not announce, even if the peer announced its id to us as if
    // it were a wtxid.
    const TxChainInv unannounced{{parent->GetWitnessHash(), child->GetWitnessHash()}};
    known.insert(unannounced.GetId().ToUint256());
    fallback.Add(unannounced, pool, known, last_inv);
    BOOST_CHECK(fallback.empty());

    // The transactions in the mempool and not known to the peer are queued, each once.
    fallback.Add(announce({{parent->GetWitnessHash(), missing}}), pool, known, last_inv);
    BOOST_CHECK_EQUAL(fallback.size(), 1U);
    fallback.Add(announce({{parent->GetWitnessHash(), child->GetWitnessHash()}}), pool, known, last_inv);
    fallback.Add({{parent->GetWitnessHash(), child->GetWitnessHash()}}, pool, known, last_inv);
    BOOST_CHECK_EQUAL(fallback.size(), 2U);
    known.insert(standalone->GetWitnessHash().ToUint256());
    fallback.Add(announce({{standalone->GetWitnessHash(), missing}}), pool, known, last_inv);
    BOOST_CHECK_EQUAL(fallback.size(), 2U);
    BOOST_CHECK(fallback.Take() == (std::vector{parent->GetWitnessHash(), child->GetWitnessHash()}));
    BOOST_CHECK(fallback.empty());

    // Nor transactions that entered the mempool after our last inv to the peer, which a getdata would
    // not get either.
    const auto late{Add({Confirmed()}, 1000, /*outputs=*/1, /*sequence=*/5)};
    const TxChainInv late_chain{announce({{late->GetWitnessHash(), missing}})};
    fallback.Add(late_chain, pool, known, /*last_inv_sequence=*/5);
    BOOST_CHECK(fallback.empty());
    fallback.Add(late_chain, pool, known, /*last_inv_sequence=*/6);
    BOOST_CHECK(fallback.Take() == std::vector{late->GetWitnessHash()});

    // Up to MAX_PKG_FALLBACK.
    std::vector<Wtxid> wtxids;
    for (size_t i{0}; i <= node::MAX_PKG_FALLBACK; ++i) wtxids.push_back(Add({Confirmed()}, 1000)->GetWitnessHash());
    for (size_t i{0}; i < wtxids.size(); i += 2) fallback.Add(announce({{wtxids[i], wtxids[(i + 1) % wtxids.size()]}}), pool, known, last_inv);
    BOOST_CHECK_EQUAL(fallback.size(), node::MAX_PKG_FALLBACK);
}

BOOST_AUTO_TEST_CASE(txchain_id_and_serialization)
{
    const auto w1{*Wtxid::FromHex(std::string(64, '1'))};
    const auto w2{*Wtxid::FromHex(std::string(64, '2'))};
    const auto w3{*Wtxid::FromHex(std::string(64, '3'))};

    // The chain id is deterministic and commits to the exact wtxid order.
    const TxChainInv forward{{w1, w2, w3}};
    const TxChainInv forward_again{{w1, w2, w3}};
    const TxChainInv reversed{{w3, w2, w1}};
    BOOST_CHECK(forward.GetId() == forward_again.GetId());
    BOOST_CHECK(!(forward.GetId() == reversed.GetId()));
    const TxChainInv pair{{w1, w2}};

    // txchaininv entries round-trip through serialization preserving order.
    DataStream stream;
    stream << std::vector<TxChainInv>{forward, pair};
    std::vector<TxChainInv> decoded;
    stream >> decoded;
    BOOST_REQUIRE_EQUAL(decoded.size(), 2U);
    BOOST_CHECK(decoded[0].wtxids == forward.wtxids);
    BOOST_CHECK(decoded[1].wtxids == pair.wtxids);
    BOOST_CHECK(decoded[0].GetId() == forward.GetId());
}

BOOST_AUTO_TEST_SUITE_END()
