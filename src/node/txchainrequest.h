// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_TXCHAINREQUEST_H
#define BITCOIN_NODE_TXCHAINREQUEST_H

#include <net.h>
#include <primitives/transaction_identifier.h>
#include <protocol.h>
#include <txrequest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace node {
/** Requests for linear transaction chains announced with txchaininv.
 *
 * A TxRequestTracker keyed by chain id decides which announcer to request a chain from, and when
 * (see txrequest.h), giving request delays, preferred-peer ordering, retrying the next announcer on
 * timeout, and per-peer in-flight caps for free. This class adds what that one does not keep:
 * - the chain's wtxids, for as long as an announcer is left to request it from;
 * - how the chain is requested from the peer it is in flight from: the whole missing suffix with
 *   gettxchain, or the child alone with getdata (when all ancestors are already held), which the peer
 *   answers with tx or notfound;
 * - an index of the child-alone requests by peer and child, since their reply does not name the chain.
 *
 * A child-alone request can be escalated to a full one (ToFull), e.g. when the child turns out to be
 * missing inputs because an ancestor left the mempool. It stays in flight, and gets a new expiry when
 * the full request is sent (GetFullToSend). This mirrors PackageRequestTracker for chains of any
 * length; a length-2 chain is exactly the 1-parent-1-child case.
 */
class TxChainRequestTracker
{
public:
    explicit TxChainRequestTracker(bool deterministic = false);

    /** Adds an announcement of the chain by this peer (see TxRequestTracker::ReceivedInv). */
    void ReceivedInv(NodeId peer, const TxChainInv& chain, bool preferred, std::chrono::microseconds reqtime);

    /** Deletes all of this peer's announcements and requests, and the chains no other peer announced. */
    void DisconnectedPeer(NodeId peer);

    /** The chains to request from this peer now, after expiring the requests in flight to any peer
     * (see TxRequestTracker::GetRequestable) and deleting the chains no announcer is left for. Each of
     * them is to be passed to Requested or Forget. */
    std::vector<TxChainInv> GetRequestable(NodeId peer, std::chrono::microseconds now);

    /** Marks a chain returned by GetRequestable as requested from this peer, the missing suffix or the
     * child alone, until `expiry`. Ends any request for it in flight to another peer. */
    void Requested(NodeId peer, const TxChainInv& chain, bool child_only, std::chrono::microseconds expiry);

    /** Turns the child-alone request to this peer for the chain into one for the whole chain, still in
     * flight, which ChildOnlyRequests no longer returns. GetFullToSend returns it once. */
    void ToFull(NodeId peer, const TxChainId& id);

    /** Removes and returns the chains that ToFull queued for a full request to this peer. They are in
     * flight already; their expiry becomes `expiry`. The caller must send gettxchain for each. */
    std::vector<TxChainInv> GetFullToSend(NodeId peer, std::chrono::microseconds expiry);

    /** The chains requested child alone from this peer with this child wtxid. */
    std::vector<TxChainInv> ChildOnlyRequests(NodeId peer, const Wtxid& child) const;

    /** Whether this peer announced the chain and is not done with it. */
    bool IsCandidate(NodeId peer, const TxChainId& id) const;

    /** Whether the whole chain was requested from this peer with gettxchain and the request is still in
     * flight: only then does a txchaintxns from the peer answer one of our requests. */
    bool IsRequestedFrom(NodeId peer, const TxChainId& id) const;

    /** Marks this peer's announcement of the chain as done with, and deletes it if no announcer is
     * left. */
    void ReceivedResponse(NodeId peer, const TxChainId& id);

    /** Deletes all announcements of the chain. */
    void Forget(const TxChainId& id);

    /** Number of announcements by this peer, and of those in flight (see TxRequestTracker). */
    size_t Count(NodeId peer) const;
    size_t CountInFlight(NodeId peer) const;
    /** Number of announcements in total. */
    size_t Size() const;
    /** Number of chains kept: those with an announcement that is not done with (testing only). */
    size_t CountChains() const;

    /** Run internal consistency checks (testing only). */
    void SanityCheck() const;

private:
    enum class Request : uint8_t {
        NONE,         //!< Not in flight.
        FULL,         //!< The whole chain (missing suffix), with gettxchain.
        CHILD_ONLY,   //!< The child alone, with getdata.
        FULL_TO_SEND, //!< The whole chain, after ToFull; gettxchain not sent yet.
    };

    struct Chain {
        TxChainInv chain;
        Request request{Request::NONE};
        /** The peer the request is in flight from, unless Request::NONE. */
        NodeId peer{-1};
    };

    TxRequestTracker m_tracker;
    std::map<TxChainId, Chain> m_chains;
    std::multimap<std::pair<NodeId, Wtxid>, TxChainId> m_child_only_requests;
    std::set<std::pair<NodeId, TxChainId>> m_full_to_send;

    /** The child wtxid of a chain: its last member. */
    static const Wtxid& Child(const TxChainInv& chain) { return chain.wtxids.back(); }
    /** Forget the request in flight for this chain. */
    void EndRequest(const TxChainId& id, Chain& chain);
    /** Delete the chain once none of its announcements is left to request it from. */
    void ForgetIfDone(const TxChainId& id);
};
} // namespace node

#endif // BITCOIN_NODE_TXCHAINREQUEST_H
