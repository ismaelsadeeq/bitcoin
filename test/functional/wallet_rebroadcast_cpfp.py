#!/usr/bin/env python3
# Copyright (c) present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The wallet submits a CPFP child together with its dropped received parent as a package.

When we fee-bump a payment we received and the received parent is not in the mempool, the
child cannot be accepted on its own: its low-fee parent is missing, or below the mempool
minimum. The wallet submits the two together as a package so the combined (CPFP) feerate
is evaluated as a whole, re-acquiring the dropped parent we did not create. This is covered
on both the first broadcast (commit) and the periodic resend.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

PARENT_FEERATE = 2
CHILD_FEERATE = 20
RAISED_MIN_RELAY = "0.00005"  # 5 sat/vB, above the parent but below the package feerate


class WalletRebroadcastCpfpTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def received_parent(self):
        # Sender pays node a low-fee payment; return (txid, vout) of the received output.
        node, sender = self.nodes
        recv_addr = node.getnewaddress()
        parent_txid = sender.send(outputs=[{recv_addr: 10}], fee_rate=PARENT_FEERATE)["txid"]
        self.sync_mempools()
        assert_equal(node.gettransaction(parent_txid)["details"][0]["category"], "receive")
        vout = next(u["vout"] for u in node.listunspent(0)
                    if u["txid"] == parent_txid and u["address"] == recv_addr)
        return parent_txid, vout

    def test_first_broadcast(self):
        self.log.info("First CPFP of a received parent that already dropped out of the mempool")
        node, sender = self.nodes
        parent_txid, vout = self.received_parent()
        self.disconnect_nodes(0, 1)

        # Drop the parent. Being received (not ours), it is not resubmitted on load, so it stays out.
        self.restart_node(0, extra_args=["-persistmempool=0"])
        assert_raises_rpc_error(-5, "Transaction not in mempool", node.getmempoolentry, parent_txid)

        # Fee-bump it for the first time. The child alone would be rejected because its parent
        # is missing, so the wallet submits parent+child as a package at commit time.
        child_txid = node.send(outputs=[{node.getnewaddress(): 9}],
                               inputs=[{"txid": parent_txid, "vout": vout}],
                               fee_rate=CHILD_FEERATE)["txid"]
        node.getmempoolentry(parent_txid)
        node.getmempoolentry(child_txid)

        self.generate(node, 1, sync_fun=self.no_op)  # clear node0's mempool for the next case
        self.connect_nodes(0, 1)

    def test_resend(self):
        self.log.info("Resend re-adds a dropped CPFP child with its dropped received parent as a package")
        node, sender = self.nodes
        parent_txid, vout = self.received_parent()
        child_txid = node.send(outputs=[{node.getnewaddress(): 9}],
                               inputs=[{"txid": parent_txid, "vout": vout}],
                               fee_rate=CHILD_FEERATE)["txid"]
        self.disconnect_nodes(0, 1)

        # Drop both and raise the min fee above the parent's feerate, so only the package
        # (not the parent on its own) can bring the parent back.
        self.restart_node(0, extra_args=["-persistmempool=0", "-nowallet", f"-minrelaytxfee={RAISED_MIN_RELAY}"])
        assert_equal(node.getrawmempool(), [])
        assert_greater_than(float(node.getmempoolinfo()["mempoolminfee"]), PARENT_FEERATE / 1e5)

        # Loading the wallet resubmits the child, which packages its dropped received parent.
        node.loadwallet(self.default_wallet_name)
        node.getmempoolentry(parent_txid)
        node.getmempoolentry(child_txid)

    def run_test(self):
        self.generate(self.nodes[1], 110)  # mature coinbase on the sender
        self.test_first_broadcast()
        self.test_resend()


if __name__ == '__main__':
    WalletRebroadcastCpfpTest(__file__).main()
