#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test bounded-tree v4 (nVersion=4) mempool relay policy.

Covers the policy-core rules of the Bounded-Tree TRUC BIP: the three-role
(fee, P2A, dust) partition, bidirectional cluster isolation (Rule 0), topology
constraints (parent-role compatibility, the leaf single-descendant seal), and
the per-transaction size cap. The two-path cluster-cap eviction is out of scope
for this increment.
"""
from decimal import Decimal

from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script_util import PAY_TO_ANCHOR
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

V4_VERSION = 4


class MempoolV4Test(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        # v4 is standard (TX_MAX_STANDARD_VERSION=4), so run under require_standard to also exercise
        # the ephemeral-dust rule (a Role 2 leaf's P2A anchor must be spent by its Role 3 child).
        self.extra_args = [[]]
        self.setup_clean_chain = True

    def check_mempool(self, txids):
        assert_equal(set(self.nodes[0].getrawmempool()), set(txids))

    def make_tx(self, utxos, *, version=V4_VERSION, fee=0, anchor=False, target_vsize=0, num_outputs=1):
        """Build a signed transaction spending `utxos` (list of {txid,vout,value} dicts).

        Produces `num_outputs` equal normal spendable outputs; with anchor=True, appends a 0-value
        P2A output (making a v4 terminal leaf). Returns (tx, utxos_created)."""
        spk = self.wallet.get_output_script()
        in_value = sum(int(COIN * u["value"]) for u in utxos)
        per_output = (in_value - fee) // num_outputs
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"])) for u in utxos]
        tx.vout = [CTxOut(per_output, spk) for _ in range(num_outputs)]
        # Put any integer-division remainder on the first output so the fee is exactly `fee`
        # (a non-zero rounding fee would misclassify a 0-fee internal node as a terminal child).
        tx.vout[0].nValue += (in_value - fee) - per_output * num_outputs
        if anchor:
            tx.vout.append(CTxOut(0, PAY_TO_ANCHOR))
        tx.version = version
        self.wallet.sign_tx(tx)
        # A P2A (anyone-can-spend, 0-value) input is spent with an empty witness, not the wallet's
        # P2WSH one. Replace (do not mutate) its witness so the CTxInWitness shared by the other inputs
        # is left intact.
        for i, u in enumerate(utxos):
            if int(COIN * u["value"]) == 0:
                tx.wit.vtxinwit[i] = CTxInWitness()
        if target_vsize:
            self.wallet._bulk_tx(tx, target_vsize)
        txid = tx.txid_hex
        created = [{"txid": txid, "vout": i, "value": Decimal(tx.vout[i].nValue) / COIN}
                   for i in range(len(tx.vout))]
        return tx, created

    def fund(self):
        return self.wallet.get_utxo(confirmed_only=True)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 110)
        node = self.nodes[0]

        self.test_leaf_child_package()
        self.test_unspent_dust()
        self.test_role_partition()
        self.test_isolation()
        self.test_child_of_child()
        self.test_child_of_child_in_package()
        self.test_size_cap()
        self.test_cluster_cap()
        self.test_path1_brother_preservation()
        self.test_submitpackage_chain()

    def test_leaf_child_package(self):
        self.log.info("A v4 terminal leaf + terminal child relay as a package")
        node = self.nodes[0]
        leaf, leaf_utxos = self.make_tx([self.fund()], anchor=True)
        # Child (role 3): fee > 0, no P2A, spends the leaf's normal output and its ephemeral P2A anchor.
        child, _ = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=5000)
        res = node.submitpackage([leaf.serialize().hex(), child.serialize().hex()])
        assert_equal(res["package_msg"], "success")
        self.check_mempool([leaf.txid_hex, child.txid_hex])
        self.generate(node, 1)
        self.check_mempool([])

    def test_unspent_dust(self):
        self.log.info("A v4 leaf whose child leaves the P2A anchor unspent is rejected (ephemeral dust)")
        node = self.nodes[0]
        leaf, leaf_utxos = self.make_tx([self.fund()], anchor=True)
        # Child spends only the normal output, leaving the leaf's ephemeral P2A anchor unspent.
        child, _ = self.make_tx([leaf_utxos[0]], fee=5000)
        res = node.submitpackage([leaf.serialize().hex(), child.serialize().hex()])
        assert res["package_msg"] != "success", res["package_msg"]
        self.check_mempool([])

    def test_role_partition(self):
        self.log.info("A v4 tx that matches no (fee, P2A, dust) role is rejected")
        node = self.nodes[0]
        # fee > 0 AND a P2A (dust) output is not a valid role. Under require_standard the ephemeral-dust
        # rule ("a tx with a dust output must be 0-fee") rejects this fee-paying anchor before the v4
        # role check would; both reject it, and the role classification itself is covered by the unit
        # tests (pkgrelay/v4 fuzz).
        bad, _ = self.make_tx([self.fund()], fee=5000, anchor=True)
        assert_raises_rpc_error(-26, "dust, tx with dust output must be 0-fee", node.sendrawtransaction, bad.serialize().hex())

    def test_isolation(self):
        self.log.info("v4 and non-v4 cannot spend each other's unconfirmed outputs")
        node = self.nodes[0]
        # A confirmed-funded v2 parent in the mempool, then a v4 child spending it.
        v2_parent, v2_utxos = self.make_tx([self.fund()], version=2, fee=5000)
        node.sendrawtransaction(v2_parent.serialize().hex())
        v4_child, _ = self.make_tx([v2_utxos[0]], version=V4_VERSION, fee=5000)
        assert_raises_rpc_error(-26, "v4-violation", node.sendrawtransaction, v4_child.serialize().hex())

        # A v4 leaf+child in the mempool, then a v2 tx spending the v4 child's output.
        leaf, leaf_utxos = self.make_tx([self.fund()], anchor=True)
        child, child_utxos = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=5000)
        node.submitpackage([leaf.serialize().hex(), child.serialize().hex()])
        v2_grandchild, _ = self.make_tx([child_utxos[0]], version=2, fee=5000)
        assert_raises_rpc_error(-26, "v4-violation", node.sendrawtransaction, v2_grandchild.serialize().hex())
        self.generate(node, 1)
        self.check_mempool([])

    def test_child_of_child(self):
        self.log.info("A v4 terminal child cannot have a v4 descendant")
        node = self.nodes[0]
        leaf, leaf_utxos = self.make_tx([self.fund()], anchor=True)
        child, child_utxos = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=5000)
        node.submitpackage([leaf.serialize().hex(), child.serialize().hex()])
        grandchild, _ = self.make_tx([child_utxos[0]], version=V4_VERSION, fee=5000)
        assert_raises_rpc_error(-26, "v4-violation", node.sendrawtransaction, grandchild.serialize().hex())
        self.generate(node, 1)
        self.check_mempool([])

    def test_child_of_child_in_package(self):
        self.log.info("A v4 terminal child cannot parent another v4 child within one package")
        node = self.nodes[0]
        # P is a fee-paying terminal child (role 3) that would fail alone (1 sat), but the package
        # feerate is carried by C. Without per-tx base-fee classification, P would be misread as an
        # internal node and [P, C] would enter the mempool as a Role 3 -> Role 3 violation.
        p, p_utxos = self.make_tx([self.fund()], version=V4_VERSION, fee=1)
        c, _ = self.make_tx([p_utxos[0]], version=V4_VERSION, fee=10000)
        res = node.submitpackage([p.serialize().hex(), c.serialize().hex()])
        assert res["package_msg"].startswith("v4-violation"), res["package_msg"]
        assert "cannot spend terminal child" in res["package_msg"], res["package_msg"]
        self.check_mempool([])

    def test_size_cap(self):
        self.log.info("A v4 transaction above MAX_V4_TX_VSIZE is rejected")
        node = self.nodes[0]
        # A standalone terminal child (fee > 0, no parent) bulked past MAX_V4_TX_VSIZE.
        big, _ = self.make_tx([self.fund()], fee=5000, target_vsize=1500)
        assert_raises_rpc_error(-26, "v4-violation", node.sendrawtransaction, big.serialize().hex())
        self.check_mempool([])

    def test_cluster_cap(self):
        self.log.info("A v4 branch that would push its cluster past MAX_V4_CLUSTER_VSIZE is rejected")
        node = self.nodes[0]
        # Shared internal root G (role 1) with many outputs for sibling branches, brought into the
        # mempool with a fee-paying child spending G directly (role 3 on role 1) so submitpackage sees
        # a valid child-with-parents package and the cluster has a mineable chunk.
        g, g_utxos = self.make_tx([self.fund()], num_outputs=12, target_vsize=1000)
        child0, _ = self.make_tx([g_utxos[0]], fee=20000)
        assert_equal(node.submitpackage([g.serialize().hex(), child0.serialize().hex()])["package_msg"], "success")
        in_mempool = {g.txid_hex, child0.txid_hex}

        # Attach sibling leaf+child branches off G's other outputs (~2,000 vB each) until one would
        # exceed the 16,000 vB cluster cap; that package MUST be rejected while the rest stay.
        rejected = False
        for i in range(1, 12):
            leaf, leaf_utxos = self.make_tx([g_utxos[i]], anchor=True, target_vsize=1000)
            child, _ = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=20000, target_vsize=1000)
            res = node.submitpackage([leaf.serialize().hex(), child.serialize().hex()])
            if res["package_msg"] == "success":
                in_mempool.update({leaf.txid_hex, child.txid_hex})
            else:
                assert res["package_msg"].startswith("v4-violation"), res["package_msg"]
                assert "cluster size limit" in res["package_msg"], res["package_msg"]
                rejected = True
                break
        assert rejected, "expected a sibling branch to be rejected at the cluster cap"
        self.check_mempool(list(in_mempool))
        self.generate(node, 1)
        self.check_mempool([])


    def test_path1_brother_preservation(self):
        self.log.info("Rule 8 Path 1 evicts only the lowest-feerate sibling chunk, keeping the rest")
        node = self.nodes[0]
        # Shared root G with a fee-paying child to anchor it in the mempool.
        g, g_utxos = self.make_tx([self.fund()], num_outputs=12, target_vsize=1000)
        child0, _ = self.make_tx([g_utxos[0]], fee=20000)
        assert_equal(node.submitpackage([g.serialize().hex(), child0.serialize().hex()])["package_msg"], "success")
        kept = {g.txid_hex, child0.txid_hex}

        # One low-feerate sibling branch (the eviction target).
        leaf_lo, leaf_lo_utxos = self.make_tx([g_utxos[1]], anchor=True, target_vsize=1000)
        child_lo, _ = self.make_tx([leaf_lo_utxos[0], leaf_lo_utxos[1]], fee=3000, target_vsize=1000)
        assert_equal(node.submitpackage([leaf_lo.serialize().hex(), child_lo.serialize().hex()])["package_msg"], "success")
        low_branch = {leaf_lo.txid_hex, child_lo.txid_hex}

        # High-feerate sibling branches filling the cluster toward the 16,000 vB cap.
        for i in range(2, 8):
            leaf, leaf_utxos = self.make_tx([g_utxos[i]], anchor=True, target_vsize=1000)
            hi_child, _ = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=60000, target_vsize=1000)
            assert_equal(node.submitpackage([leaf.serialize().hex(), hi_child.serialize().hex()])["package_msg"], "success")
            kept.update({leaf.txid_hex, hi_child.txid_hex})
        self.check_mempool(list(kept | low_branch))

        # A single high-feerate tx spending G directly pushes the cluster over the cap; Path 1 should
        # evict just the low-feerate sibling branch (not the high-feerate ones) and accept it.
        alice, _ = self.make_tx([g_utxos[8]], fee=60000, target_vsize=1000)
        node.sendrawtransaction(alice.serialize().hex())
        kept.add(alice.txid_hex)
        self.check_mempool(list(kept))  # high-feerate siblings and G preserved; low branch gone
        mempool = set(node.getrawmempool())
        assert low_branch.isdisjoint(mempool), f"low-feerate branch should be evicted: {low_branch & mempool}"
        self.generate(node, 1)
        self.check_mempool([])


    def test_submitpackage_chain(self):
        self.log.info("submitpackage accepts a deep v4 linear chain (ancestor package)")
        node = self.nodes[0]
        # A 4-transaction linear chain: two internal nodes, a terminal leaf, and the fee-paying child.
        n1, n1_utxos = self.make_tx([self.fund()])
        n2, n2_utxos = self.make_tx([n1_utxos[0]])
        leaf, leaf_utxos = self.make_tx([n2_utxos[0]], anchor=True)
        child, _ = self.make_tx([leaf_utxos[0], leaf_utxos[1]], fee=20000)
        res = node.submitpackage([n1.serialize().hex(), n2.serialize().hex(),
                                  leaf.serialize().hex(), child.serialize().hex()])
        assert_equal(res["package_msg"], "success")
        self.check_mempool([n1.txid_hex, n2.txid_hex, leaf.txid_hex, child.txid_hex])
        self.generate(node, 1)
        self.check_mempool([])


if __name__ == "__main__":
    MempoolV4Test(__file__).main()
