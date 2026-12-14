#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test linear chain package relay (pkgrelay-txchain): txchaininv, gettxchain, txchaintxns, txchainnotfound."""
import time
from decimal import Decimal

from test_framework.messages import (
    PKGRELAY_TXCHAIN_FEATURE,
    TxChainInv,
    msg_gettxchain,
    msg_txchaininv,
    msg_txchainnotfound,
    msg_txchaintxns,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

# Protocol limits (see src/protocol.h).
MAX_TXCHAININV_SZ = 64
MAX_GETTXCHAIN_SZ = 32
MIN_TXCHAIN_LEN = 2
MAX_TXCHAIN_LEN = 16

# Chain requests are scheduled with the usual relay delays, so advance mocktime while waiting.
NONPREF_PEER_TX_DELAY = 2


class ChainPeer(P2PInterface):
    def __init__(self, wtxidrelay=True, txchainrelay=True):
        super().__init__(wtxidrelay=wtxidrelay, pkgrelay=True, txchainrelay=txchainrelay)
        self.gettxchain_received = []
        self.txchaininv_received = []
        self.txchainnotfound_received = []
        self.getdata_received = []
        self.features_received = []

    def on_gettxchain(self, message):
        self.gettxchain_received.append(message)

    def on_txchaininv(self, message):
        self.txchaininv_received.append(message)

    def on_txchainnotfound(self, message):
        self.txchainnotfound_received.append(message)

    def on_getdata(self, message):
        self.getdata_received.extend(message.inv)

    def on_feature(self, message):
        self.features_received.append(message.feature_id)


def wtxid_int(tx_dict):
    return int(tx_dict["wtxid"], 16)


class ChainRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        # node2 runs without package relay, for the negotiation test.
        self.extra_args = [[], [], ["-pkgrelay=0"]]

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 110)
        for node in self.nodes:
            node.setmocktime(int(time.time()))
        self.test_recipient_fetches_and_validates()
        self.nodes[0].disconnect_p2ps()
        self.test_reject_cache()
        self.nodes[0].disconnect_p2ps()
        self.test_negotiation()
        self.nodes[0].disconnect_p2ps()
        self.nodes[2].disconnect_p2ps()
        self.test_oversized_messages()
        self.nodes[0].disconnect_p2ps()
        self.test_node_to_node()
        self.test_node_to_node_chain()

    def make_pair(self):
        """A low-fee parent + high-fee child: a length-2 chain the parent needs the child to relay."""
        parent = self.wallet.create_self_transfer(fee=Decimal("0.00000250"))
        child = self.wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"], fee=Decimal("0.00010000"))
        return parent, child

    def make_chain(self, length):
        """A linear chain of `length` txs: zero-fee ancestors paid for by the terminal child."""
        txs = [self.wallet.create_self_transfer(fee_rate=Decimal("0"))]
        for _ in range(length - 2):
            txs.append(self.wallet.create_self_transfer(utxo_to_spend=txs[-1]["new_utxo"], fee_rate=Decimal("0")))
        txs.append(self.wallet.create_self_transfer(utxo_to_spend=txs[-1]["new_utxo"], fee=Decimal("0.00020000")))
        return txs

    def test_recipient_fetches_and_validates(self):
        self.log.info("A node fetches a peer-announced chain via gettxchain and accepts the txchaintxns")
        node = self.nodes[0]
        peer = node.add_p2p_connection(ChainPeer())
        parent, child = self.make_pair()

        chain = TxChainInv([wtxid_int(parent), wtxid_int(child)])
        peer.send_and_ping(msg_txchaininv([chain]))

        # The node schedules the request with the usual delay, then sends gettxchain.
        def got_gettxchain():
            node.bumpmocktime(NONPREF_PEER_TX_DELAY)
            return len(peer.gettxchain_received) > 0
        peer.wait_until(got_gettxchain)
        requested = peer.gettxchain_received[0].chains[0]
        assert_equal(requested.wtxids, [wtxid_int(parent), wtxid_int(child)])

        # Serving the chain gets both transactions accepted into the mempool.
        peer.send_and_ping(msg_txchaintxns([parent["tx"], child["tx"]]))
        mempool = node.getrawmempool()
        assert parent["txid"] in mempool, "parent should be accepted via the chain"
        assert child["txid"] in mempool, "child should be accepted via the chain"
        self.generate(node, 1)

    def test_reject_cache(self):
        self.log.info("A rejected chain is not re-requested until a new block resets the cache")
        node = self.nodes[0]
        peer = node.add_p2p_connection(ChainPeer())
        # A chain whose package pays far below the minimum relay fee: rejected, but not for missing inputs.
        parent = self.wallet.create_self_transfer(fee=Decimal("0.00000001"))
        child = self.wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"], fee=Decimal("0.00000001"))
        chain = TxChainInv([wtxid_int(parent), wtxid_int(child)])

        peer.send_and_ping(msg_txchaininv([chain]))
        def got_gettxchain():
            node.bumpmocktime(NONPREF_PEER_TX_DELAY)
            return len(peer.gettxchain_received) >= 1
        peer.wait_until(got_gettxchain)
        peer.send_and_ping(msg_txchaintxns([parent["tx"], child["tx"]]))
        assert parent["txid"] not in node.getrawmempool(), "low-fee chain should be rejected"

        # Re-announcing the same chain id is ignored while it is cached: no new gettxchain even after
        # the request delay would have elapsed.
        peer.gettxchain_received.clear()
        peer.send_and_ping(msg_txchaininv([chain]))
        node.bumpmocktime(2 * NONPREF_PEER_TX_DELAY)
        peer.sync_with_ping()
        assert_equal(len(peer.gettxchain_received), 0)

        # A new block resets the cache, so the chain can be requested again.
        self.generate(node, 1)
        peer.gettxchain_received.clear()
        peer.send_and_ping(msg_txchaininv([chain]))
        peer.wait_until(got_gettxchain)

    def test_negotiation(self):
        self.log.info("txchain relay is offered only on tx-relay connections, and used only when both sides negotiate it")
        node = self.nodes[0]
        parent, child = self.make_pair()
        chain = TxChainInv([wtxid_int(parent), wtxid_int(child)])

        # A peer that offers txchain relay but not wtxidrelay has it dropped: its txchaininv is ignored.
        no_wtxid = node.add_p2p_connection(ChainPeer(wtxidrelay=False))
        no_wtxid.send_and_ping(msg_txchaininv([chain]))
        node.bumpmocktime(NONPREF_PEER_TX_DELAY)
        no_wtxid.sync_with_ping()
        assert_equal(no_wtxid.gettxchain_received, [])

        # A block-relay-only peer is not offered txchain relay, and a txchaininv from it disconnects it.
        block_relay = node.add_outbound_p2p_connection(ChainPeer(), p2p_idx=0, connection_type="block-relay-only")
        assert PKGRELAY_TXCHAIN_FEATURE not in block_relay.features_received
        block_relay.send_without_ping(msg_txchaininv([chain]))
        block_relay.wait_for_disconnect()

        # A node started with -pkgrelay=0 neither offers nor uses txchain relay.
        off = self.nodes[2]
        peer = off.add_p2p_connection(ChainPeer())
        assert_equal(peer.features_received, [])
        peer.send_and_ping(msg_txchaininv([chain]))
        off.bumpmocktime(NONPREF_PEER_TX_DELAY)
        peer.sync_with_ping()
        assert_equal(peer.gettxchain_received, [])

    def test_oversized_messages(self):
        self.log.info("A txchaininv over MAX_TXCHAININV_SZ, a malformed chain length, or a gettxchain over MAX_GETTXCHAIN_SZ disconnects the peer")
        node = self.nodes[0]
        two = [1, 2]
        disconnecting = [
            msg_txchaininv([TxChainInv([i, i + 1]) for i in range(MAX_TXCHAININV_SZ + 1)]),
            msg_txchaininv([TxChainInv([1])]),                              # below MIN_TXCHAIN_LEN
            msg_txchaininv([TxChainInv(list(range(MAX_TXCHAIN_LEN + 1)))]), # above MAX_TXCHAIN_LEN
            msg_gettxchain([TxChainInv(two) for _ in range(MAX_GETTXCHAIN_SZ + 1)]),
        ]
        for msg in disconnecting:
            peer = node.add_p2p_connection(ChainPeer())
            peer.send_without_ping(msg)
            peer.wait_for_disconnect()

        self.log.info("Empty lists are ignored")
        peer = node.add_p2p_connection(ChainPeer())
        for msg in [msg_txchaininv([]), msg_gettxchain([]), msg_txchainnotfound([])]:
            peer.send_and_ping(msg)
        assert peer.is_connected

    def test_node_to_node(self):
        self.log.info("Two chain-relay nodes propagate a low-fee parent via its child end to end")
        node0, node1 = self.nodes[0], self.nodes[1]
        self.connect_nodes(0, 1)
        self.sync_blocks([node0, node1])
        parent, child = self.make_pair()
        node0.submitpackage([parent["hex"], child["hex"]])

        def arrived():
            for node in [node0, node1]:
                node.bumpmocktime(1)
            return child["txid"] in node1.getrawmempool()
        self.wait_until(arrived)
        assert parent["txid"] in node1.getrawmempool(), "parent propagated via the chain, not stranded"

    def test_node_to_node_chain(self):
        self.log.info("Two chain-relay nodes propagate a 4-tx linear chain end to end")
        node0, node1 = self.nodes[0], self.nodes[1]
        chain = self.make_chain(4)
        node0.submitpackage([t["hex"] for t in chain])

        def arrived():
            for node in [node0, node1]:
                node.bumpmocktime(1)
            return chain[-1]["txid"] in node1.getrawmempool()
        self.wait_until(arrived)
        for t in chain:
            assert t["txid"] in node1.getrawmempool(), f"{t['txid']} not propagated via the chain"


if __name__ == "__main__":
    ChainRelayTest(__file__).main()
