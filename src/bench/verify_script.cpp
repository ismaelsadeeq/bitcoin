// Copyright (c) 2016-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <bench/bench.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <crypto/common.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/verify_flags.h>
#include <span.h>
#include <test/util/script.h>
#include <test/util/transaction_utils.h>
#include <uint256.h>
#include <util/check.h>
#include <util/translation.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

enum class ScriptType {
    P2WPKH, // segwitv0, witness-pubkey-hash (ECDSA signature)
    P2TR_KeyPath, // segwitv1, taproot key-path spend (Schnorr signature)
    P2TR_ScriptPath, // segwitv1, taproot script-path spend (Tapscript leaf with a single OP_CHECKSIG)
};

static size_t ExpectedWitnessStackSize(ScriptType script_type)
{
    switch (script_type) {
    case ScriptType::P2WPKH: return 2; // [pubkey, signature]
    case ScriptType::P2TR_KeyPath: return 1; // [signature]
    case ScriptType::P2TR_ScriptPath: return 3; // [signature, tapscript, control block]
    } // no default case, so the compiler can warn about missing cases
    AssertUnreachable();
}

// Microbenchmark for verification of standard scripts.
static void VerifyScriptBench(benchmark::Bench& bench, ScriptType script_type)
{
    ECC_Context ecc_context{};

    // Create deterministic key material needed for output script creation / signing
    CKey privkey;
    privkey.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
    CPubKey pubkey = privkey.GetPubKey();
    XOnlyPubKey xonly_pubkey{pubkey};
    CKeyID key_id = pubkey.GetID();

    FlatSigningProvider keystore;
    keystore.keys.emplace(key_id, privkey);
    keystore.pubkeys.emplace(key_id, pubkey);

    // Create crediting and spending transactions with provided input type
    const auto dest{[&]() -> CTxDestination {
        switch (script_type) {
        case ScriptType::P2WPKH: return WitnessV0KeyHash(pubkey);
        case ScriptType::P2TR_KeyPath: return WitnessV1Taproot(xonly_pubkey);
        case ScriptType::P2TR_ScriptPath:
            TaprootBuilder builder;
            builder.Add(0, CScript() << ToByteVector(xonly_pubkey) << OP_CHECKSIG, TAPROOT_LEAF_TAPSCRIPT);
            builder.Finalize(XOnlyPubKey::NUMS_H); // effectively unspendable key-path
            const auto output{builder.GetOutput()};
            keystore.tr_trees.emplace(output, builder);
            return output;
        } // no default case, so the compiler can warn about missing cases
        AssertUnreachable();
    }()};
    const CMutableTransaction& txCredit = BuildCreditingTransaction(GetScriptForDestination(dest), 1);
    CMutableTransaction txSpend = BuildSpendingTransaction(/*scriptSig=*/{}, /*scriptWitness=*/{}, CTransaction(txCredit));

    // Sign spending transaction, precompute transaction data
    PrecomputedTransactionData txdata;
    {
        const std::map<COutPoint, Coin> coins{
            {txSpend.vin[0].prevout, Coin(txCredit.vout[0], /*nHeightIn=*/100, /*fCoinBaseIn=*/false)}
        };
        std::map<int, bilingual_str> input_errors;
        bool complete = SignTransaction(txSpend, &keystore, coins, {.sighash_type = SIGHASH_ALL}, input_errors);
        assert(complete);
        // Weak sanity check on witness data to ensure we produced the intended spending type
        assert(txSpend.vin[0].scriptWitness.size() == ExpectedWitnessStackSize(script_type));
        txdata.Init(txSpend, /*spent_outputs=*/{txCredit.vout[0]});
    }

    // Benchmark.
    bench.unit("script").run([&] {
        ScriptError err;
        bool success = VerifyScript(
            txSpend.vin[0].scriptSig,
            txCredit.vout[0].scriptPubKey,
            &txSpend.vin[0].scriptWitness,
            STANDARD_SCRIPT_VERIFY_FLAGS,
            MutableTransactionSignatureChecker(&txSpend, 0, txCredit.vout[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL),
            &err);
        assert(err == SCRIPT_ERR_OK);
        assert(success);
    });
}

static void VerifyScriptP2WPKH(benchmark::Bench& bench) { VerifyScriptBench(bench, ScriptType::P2WPKH); }
static void VerifyScriptP2TR_KeyPath(benchmark::Bench& bench) { VerifyScriptBench(bench, ScriptType::P2TR_KeyPath); }
static void VerifyScriptP2TR_ScriptPath(benchmark::Bench& bench) { VerifyScriptBench(bench, ScriptType::P2TR_ScriptPath); }

// Fixed key for the Tapscript benchmarks so the leaf and signatures are identical across runs.
static CKey TapscriptBenchKey()
{
    CKey privkey;
    privkey.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
    return privkey;
}

// Benchmark a Tapscript leaf via EvalScript directly so the exact validation weight budget can be
// granted without constructing and hashing multi-megabyte witness padding, and without measuring
// Taproot commitment verification. Starts on a stack of `num_sigs` distinct signatures followed by
// `tail`.
static void TapscriptLeafBench(benchmark::Bench& bench, const CKey& privkey, const XOnlyPubKey& pubkey,
                               const CScript& leaf, int checks, int num_sigs,
                               const std::vector<std::vector<unsigned char>>& tail)
{
    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vout.emplace_back(1, CScript{});
    const CTxOut spent_output{2, GetScriptForDestination(WitnessV1Taproot{pubkey})};

    // The input has no witness since EvalScript is called directly rather than through
    // VerifyScript(), so force Taproot precomputation.
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {spent_output}, /*force=*/true);
    const MutableTransactionSignatureChecker checker{&tx, /*nInIn=*/0, spent_output.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};

    ScriptExecutionData initial_execdata{TapscriptExecutionData(leaf, int64_t{checks} * VALIDATION_WEIGHT_PER_SIGOP_PASSED)};

    // The sighash does not commit to the stack, so signatures can be made for this execution.
    // Varying the auxiliary randomness yields distinct valid BIP340 signatures for the same sighash
    // and public key. SIGHASH_DEFAULT signatures are bare 64-byte signatures without a hashtype byte.
    uint256 sighash;
    Assert(SignatureHashSchnorr(sighash, initial_execdata, tx, /*in_pos=*/0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
    const KeyPair keypair{privkey.ComputeKeyPair(/*merkle_root=*/nullptr)};
    std::vector<std::vector<unsigned char>> initial_stack;
    initial_stack.reserve(num_sigs + tail.size());
    for (int i{0}; i < num_sigs; ++i) {
        auto& sig{initial_stack.emplace_back(64)};
        uint256 aux{};
        WriteLE32(aux.begin(), static_cast<uint32_t>(i));
        Assert(keypair.SignSchnorr(sighash, sig, aux));
    }
    initial_stack.insert(initial_stack.end(), tail.begin(), tail.end());
    const std::vector<std::vector<unsigned char>> expected_stack{{1}};

    bench.unit("script").run([&] {
        // Fresh stack and execution data (holding the sig cache) on every run. Spending the granted
        // weight down to zero verifies every check executed and was charged.
        auto stack{initial_stack};
        ScriptExecutionData execdata{initial_execdata};
        ScriptError err;
        const bool ret{EvalScript(stack, leaf, SCRIPT_VERIFY_TAPROOT, checker, SigVersion::TAPSCRIPT, execdata, &err)};
        Assert(ret && err == SCRIPT_ERR_OK && stack == expected_stack && execdata.m_validation_weight_left == 0);
    });
}

// Repeat one signature check up to the block validation-weight bound: all but the first hit the cache.
static void TapscriptSameSigChecks(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    const CKey privkey{TapscriptBenchKey()};
    const XOnlyPubKey pubkey{privkey.GetPubKey()};
    // Repeated signature checks in a single input are only bounded by the validation weight budget,
    // which is capped at ~MAX_BLOCK_WEIGHT / VALIDATION_WEIGHT_PER_SIGOP_PASSED (~80k).
    constexpr int checks{static_cast<int>(MAX_BLOCK_WEIGHT / VALIDATION_WEIGHT_PER_SIGOP_PASSED)};

    // The signature and public key start on the stack; duplicate the pair for every check. The last
    // check is OP_CHECKSIG, leaving a single true value on the stack.
    CScript leaf;
    leaf.reserve(2 * checks - 1);
    for (int i{0}; i < checks - 1; ++i) leaf << OP_2DUP << OP_CHECKSIGVERIFY;
    leaf << OP_CHECKSIG;

    TapscriptLeafBench(bench, privkey, pubkey, leaf, checks, /*num_sigs=*/1, /*tail=*/{ToByteVector(pubkey)});
}

// Perform as many distinct signature checks as a Tapscript leaf may: every check misses the cache.
static void TapscriptDistinctSigChecks(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    const CKey privkey{TapscriptBenchKey()};
    const XOnlyPubKey pubkey{privkey.GetPubKey()};
    const auto pubkey_bytes{ToByteVector(pubkey)};
    // Distinct signatures must come from the stack (capped at MAX_STACK_SIZE), and one slot is
    // needed for the public key of the check being performed.
    constexpr int checks{MAX_STACK_SIZE - 1};

    // One signature per check is consumed off the stack against a key pushed by the leaf. The last
    // check is OP_CHECKSIG, leaving a single true value on the stack.
    CScript leaf;
    leaf.reserve(checks * (1 + pubkey_bytes.size() + 1));
    for (int i{0}; i < checks - 1; ++i) leaf << pubkey_bytes << OP_CHECKSIGVERIFY;
    leaf << pubkey_bytes << OP_CHECKSIG;

    TapscriptLeafBench(bench, privkey, pubkey, leaf, checks, /*num_sigs=*/checks, /*tail=*/{});
}

static void VerifyNestedIfScript(benchmark::Bench& bench)
{
    std::vector<std::vector<unsigned char>> stack;
    CScript script;
    for (int i = 0; i < 100; ++i) {
        script << OP_1 << OP_IF;
    }
    for (int i = 0; i < 1000; ++i) {
        script << OP_1;
    }
    for (int i = 0; i < 100; ++i) {
        script << OP_ENDIF;
    }
    bench.unit("script")
        .setup([&] { stack.clear(); })
        .run([&] {
            ScriptError error;
            const bool ret{EvalScript(stack, script, /*flags=*/0, BaseSignatureChecker(), SigVersion::BASE, &error)};
            assert(ret && error == SCRIPT_ERR_OK);
        });
}

BENCHMARK(VerifyScriptP2WPKH);
BENCHMARK(VerifyScriptP2TR_KeyPath);
BENCHMARK(VerifyScriptP2TR_ScriptPath);
BENCHMARK(TapscriptSameSigChecks);
BENCHMARK(TapscriptDistinctSigChecks);
BENCHMARK(VerifyNestedIfScript);
