// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/txchainrequest.h>
#include <primitives/transaction_identifier.h>
#include <protocol.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <vector>

namespace {
constexpr int MAX_PEERS{4};
constexpr int MAX_WTXIDS{4};

/** Chains of length 2 and 3 over a few wtxids, so that several share a child or a prefix. */
std::vector<TxChainInv> MakeChains()
{
    std::array<Wtxid, MAX_WTXIDS> wtxids;
    for (int i{0}; i < MAX_WTXIDS; ++i) wtxids[i] = Wtxid::FromUint256(uint256{static_cast<uint8_t>(i + 1)});
    std::vector<TxChainInv> chains;
    for (int a{0}; a < MAX_WTXIDS; ++a) {
        for (int b{0}; b < MAX_WTXIDS; ++b) {
            if (a == b) continue;
            chains.push_back(TxChainInv{{wtxids[a], wtxids[b]}});
            for (int c{0}; c < MAX_WTXIDS; ++c) {
                if (c != a && c != b) chains.push_back(TxChainInv{{wtxids[a], wtxids[b], wtxids[c]}});
            }
        }
    }
    return chains;
}
} // namespace

// The data structures of TxChainRequestTracker stay consistent with its TxRequestTracker (SanityCheck),
// and a chain is kept exactly as long as a peer announced it and is not done with it, whatever the
// sequence of calls.
FUZZ_TARGET(txchainrequest)
{
    FuzzedDataProvider fuzzed_data_provider(buffer.data(), buffer.size());
    static const std::vector<TxChainInv> CHAINS{MakeChains()};
    node::TxChainRequestTracker tracker{/*deterministic=*/true};
    std::chrono::microseconds now{244466666};

    const auto consume_chain{[&] { return CHAINS[fuzzed_data_provider.ConsumeIntegralInRange<size_t>(0, CHAINS.size() - 1)]; }};
    const auto consume_peer{[&] { return fuzzed_data_provider.ConsumeIntegralInRange<NodeId>(0, MAX_PEERS - 1); }};

    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool(), 1000) {
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                const std::chrono::microseconds delay{fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 10'000'000)};
                tracker.ReceivedInv(consume_peer(), consume_chain(), fuzzed_data_provider.ConsumeBool(), now + delay);
            },
            [&] { tracker.DisconnectedPeer(consume_peer()); },
            [&] {
                const NodeId peer{consume_peer()};
                for (const TxChainInv& chain : tracker.GetRequestable(peer, now)) {
                    if (fuzzed_data_provider.ConsumeBool()) {
                        const std::chrono::microseconds timeout{fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(1, 60'000'000)};
                        const bool child_only{fuzzed_data_provider.ConsumeBool()};
                        tracker.Requested(peer, chain, child_only, now + timeout);
                        assert(tracker.IsRequestedFrom(peer, chain.GetId()) == !child_only);
                    } else {
                        tracker.Forget(chain.GetId());
                    }
                }
            },
            [&] {
                // A reply to a child-alone request missing inputs, or a notfound with an ancestor gone.
                const NodeId peer{consume_peer()};
                const auto chains{tracker.ChildOnlyRequests(peer, consume_chain().wtxids.back())};
                for (const TxChainInv& chain : chains) {
                    if (fuzzed_data_provider.ConsumeBool()) tracker.ToFull(peer, chain.GetId());
                }
            },
            [&] {
                const NodeId peer{consume_peer()};
                const std::chrono::microseconds timeout{fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(1, 60'000'000)};
                for (const TxChainInv& chain : tracker.GetFullToSend(peer, now + timeout)) {
                    assert(tracker.IsCandidate(peer, chain.GetId()));
                    assert(tracker.IsRequestedFrom(peer, chain.GetId()));
                }
            },
            [&] { tracker.ReceivedResponse(consume_peer(), consume_chain().GetId()); },
            [&] { tracker.Forget(consume_chain().GetId()); },
            [&] { now += std::chrono::microseconds{fuzzed_data_provider.ConsumeIntegralInRange<int64_t>(0, 120'000'000)}; },
            [&] { tracker.SanityCheck(); },
            [&] {
                size_t candidates{0};
                for (const TxChainInv& chain : CHAINS) {
                    bool candidate{false};
                    int requested_from{0};
                    for (NodeId peer{0}; peer < MAX_PEERS; ++peer) {
                        candidate |= tracker.IsCandidate(peer, chain.GetId());
                        if (tracker.IsRequestedFrom(peer, chain.GetId())) {
                            assert(tracker.IsCandidate(peer, chain.GetId()));
                            ++requested_from;
                        }
                    }
                    assert(requested_from <= 1);
                    candidates += candidate;
                }
                assert(tracker.CountChains() == candidates);
            });
    }
}
