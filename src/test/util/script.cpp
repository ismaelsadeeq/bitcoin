// Copyright (c) 2021-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/script.h>

#include <script/interpreter.h>

bool IsValidFlagCombination(script_verify_flags flags)
{
    if (flags & SCRIPT_VERIFY_CLEANSTACK && ~flags & (SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)) return false;
    if (flags & SCRIPT_VERIFY_WITNESS && ~flags & SCRIPT_VERIFY_P2SH) return false;
    return true;
}

ScriptExecutionData TapscriptExecutionData(const CScript& leaf, int64_t validation_weight)
{
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_validation_weight_left_init = true;
    execdata.m_validation_weight_left = validation_weight;
    return execdata;
}
