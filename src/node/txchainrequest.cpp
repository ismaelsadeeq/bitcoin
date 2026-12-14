// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/txchainrequest.h>

#include <util/check.h>

#include <algorithm>
#include <cassert>

namespace node {
namespace {
/** TxRequestTracker takes a GenTxid; the chain id stands in for a wtxid there, and only there. */
GenTxid ToGenTxid(const TxChainId& id) { return Wtxid::FromUint256(id.ToUint256()); }
} // namespace

TxChainRequestTracker::TxChainRequestTracker(bool deterministic) : m_tracker{deterministic} {}

void TxChainRequestTracker::ReceivedInv(NodeId peer, const TxChainInv& chain, bool preferred, std::chrono::microseconds reqtime)
{
    const TxChainId id{chain.GetId()};
    m_chains.try_emplace(id, Chain{chain});
    m_tracker.ReceivedInv(peer, ToGenTxid(id), preferred, reqtime);
}

void TxChainRequestTracker::DisconnectedPeer(NodeId peer)
{
    std::vector<uint256> hashes;
    m_tracker.GetAnnounced(peer, hashes);
    for (const uint256& hash : hashes) {
        const TxChainId id{hash};
        if (auto it{m_chains.find(id)}; it != m_chains.end() && it->second.request != Request::NONE && it->second.peer == peer) {
            EndRequest(id, it->second);
        }
    }
    m_tracker.DisconnectedPeer(peer);
    for (const uint256& hash : hashes) ForgetIfDone(TxChainId{hash});
}

std::vector<TxChainInv> TxChainRequestTracker::GetRequestable(NodeId peer, std::chrono::microseconds now)
{
    std::vector<std::pair<NodeId, GenTxid>> expired;
    const auto requestable{m_tracker.GetRequestable(peer, now, &expired)};
    for (const auto& [expired_peer, gtxid] : expired) {
        const TxChainId id{gtxid.ToUint256()};
        if (auto it{m_chains.find(id)}; it != m_chains.end() && it->second.request != Request::NONE && it->second.peer == expired_peer) {
            EndRequest(id, it->second);
        }
        ForgetIfDone(id);
    }
    std::vector<TxChainInv> chains;
    chains.reserve(requestable.size());
    for (const GenTxid& gtxid : requestable) {
        if (const auto it{m_chains.find(TxChainId{gtxid.ToUint256()})}; Assume(it != m_chains.end())) chains.push_back(it->second.chain);
    }
    return chains;
}

void TxChainRequestTracker::Requested(NodeId peer, const TxChainInv& chain, bool child_only, std::chrono::microseconds expiry)
{
    const TxChainId id{chain.GetId()};
    const auto it{m_chains.find(id)};
    if (!Assume(it != m_chains.end())) return;
    Chain& entry{it->second};
    // Like RequestedTx, which makes any other request for the chain COMPLETED. GetRequestable does not
    // return a chain that is in flight from another peer.
    if (entry.request != Request::NONE) {
        if (!Assume(entry.peer != peer)) return;
        EndRequest(id, entry);
    }
    m_tracker.RequestedTx(peer, id.ToUint256(), expiry);
    entry.request = child_only ? Request::CHILD_ONLY : Request::FULL;
    entry.peer = peer;
    if (child_only) m_child_only_requests.emplace(std::pair{peer, Child(chain)}, id);
}

void TxChainRequestTracker::ToFull(NodeId peer, const TxChainId& id)
{
    const auto it{m_chains.find(id)};
    if (!Assume(it != m_chains.end() && it->second.request == Request::CHILD_ONLY && it->second.peer == peer)) return;
    EndRequest(id, it->second);
    it->second.request = Request::FULL_TO_SEND;
    it->second.peer = peer;
    m_full_to_send.emplace(peer, id);
}

std::vector<TxChainInv> TxChainRequestTracker::GetFullToSend(NodeId peer, std::chrono::microseconds expiry)
{
    std::vector<TxChainInv> chains;
    const auto begin{m_full_to_send.lower_bound({peer, TxChainId{uint256::ZERO}})};
    auto end{begin};
    for (; end != m_full_to_send.end() && end->first == peer; ++end) {
        const auto it{m_chains.find(end->second)};
        if (!Assume(it != m_chains.end())) continue;
        it->second.request = Request::FULL;
        m_tracker.RequestedTxAgain(peer, end->second.ToUint256(), expiry);
        chains.push_back(it->second.chain);
    }
    m_full_to_send.erase(begin, end);
    return chains;
}

std::vector<TxChainInv> TxChainRequestTracker::ChildOnlyRequests(NodeId peer, const Wtxid& child) const
{
    std::vector<TxChainInv> chains;
    const auto [begin, end]{m_child_only_requests.equal_range({peer, child})};
    for (auto it{begin}; it != end; ++it) {
        if (const auto chain_it{m_chains.find(it->second)}; Assume(chain_it != m_chains.end())) chains.push_back(chain_it->second.chain);
    }
    return chains;
}

bool TxChainRequestTracker::IsCandidate(NodeId peer, const TxChainId& id) const
{
    std::vector<NodeId> peers;
    m_tracker.GetCandidatePeers(id.ToUint256(), peers);
    return std::ranges::find(peers, peer) != peers.end();
}

bool TxChainRequestTracker::IsRequestedFrom(NodeId peer, const TxChainId& id) const
{
    const auto it{m_chains.find(id)};
    return it != m_chains.end() && it->second.request == Request::FULL && it->second.peer == peer;
}

void TxChainRequestTracker::ReceivedResponse(NodeId peer, const TxChainId& id)
{
    if (auto it{m_chains.find(id)}; it != m_chains.end() && it->second.request != Request::NONE && it->second.peer == peer) {
        EndRequest(id, it->second);
    }
    m_tracker.ReceivedResponse(peer, id.ToUint256());
    ForgetIfDone(id);
}

void TxChainRequestTracker::Forget(const TxChainId& id)
{
    const auto it{m_chains.find(id)};
    if (it == m_chains.end()) return;
    EndRequest(id, it->second);
    m_tracker.ForgetTxHash(id.ToUint256());
    m_chains.erase(it);
}

size_t TxChainRequestTracker::Count(NodeId peer) const { return m_tracker.Count(peer); }
size_t TxChainRequestTracker::CountInFlight(NodeId peer) const { return m_tracker.CountInFlight(peer); }
size_t TxChainRequestTracker::Size() const { return m_tracker.Size(); }
size_t TxChainRequestTracker::CountChains() const { return m_chains.size(); }

void TxChainRequestTracker::EndRequest(const TxChainId& id, Chain& entry)
{
    if (entry.request == Request::CHILD_ONLY) {
        const auto [begin, end]{m_child_only_requests.equal_range({entry.peer, Child(entry.chain)})};
        const auto it{std::find_if(begin, end, [&](const auto& e) { return e.second == id; })};
        if (Assume(it != end)) m_child_only_requests.erase(it);
    } else if (entry.request == Request::FULL_TO_SEND) {
        Assume(m_full_to_send.erase({entry.peer, id}) == 1);
    }
    entry.request = Request::NONE;
    entry.peer = -1;
}

void TxChainRequestTracker::ForgetIfDone(const TxChainId& id)
{
    const auto it{m_chains.find(id)};
    if (it == m_chains.end()) return;
    std::vector<NodeId> peers;
    m_tracker.GetCandidatePeers(id.ToUint256(), peers);
    if (!peers.empty()) return;
    Assume(it->second.request == Request::NONE);
    m_chains.erase(it);
}

void TxChainRequestTracker::SanityCheck() const
{
    m_tracker.SanityCheck();
    std::map<NodeId, size_t> in_flight;
    for (const auto& [id, entry] : m_chains) {
        assert(entry.chain.GetId() == id);
        std::vector<NodeId> peers;
        m_tracker.GetCandidatePeers(id.ToUint256(), peers);
        assert(!peers.empty());
        if (entry.request != Request::NONE) {
            assert(std::ranges::find(peers, entry.peer) != peers.end());
            ++in_flight[entry.peer];
        }
        const auto [begin, end]{m_child_only_requests.equal_range({entry.peer, Child(entry.chain)})};
        const bool indexed{std::any_of(begin, end, [&](const auto& e) { return e.second == id; })};
        assert(indexed == (entry.request == Request::CHILD_ONLY));
        assert(m_full_to_send.contains({entry.peer, id}) == (entry.request == Request::FULL_TO_SEND));
    }
    for (const auto& [key, id] : m_child_only_requests) {
        const auto it{m_chains.find(id)};
        assert(it != m_chains.end() && it->second.request == Request::CHILD_ONLY && it->second.peer == key.first && Child(it->second.chain) == key.second);
    }
    for (const auto& [peer, id] : m_full_to_send) {
        const auto it{m_chains.find(id)};
        assert(it != m_chains.end() && it->second.request == Request::FULL_TO_SEND && it->second.peer == peer);
    }
    for (const auto& [peer, count] : in_flight) assert(m_tracker.CountInFlight(peer) == count);
}
} // namespace node
