// Automatically renames functions and protocol constants in neurostim_cli

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class RenameNeurostim extends GhidraScript {

    private void renameFn(long addrVal, String newName) {
        try {
            Function f = getFunctionAt(toAddr(addrVal));
            if (f != null) {
                f.setName(newName, SourceType.USER_DEFINED);
                println("[+] Renamed " + f.getEntryPoint() + " -> " + newName);
            } else {
                println("[!] No function at " + Long.toHexString(addrVal));
            }
        } catch (Exception e) {
            println("[!] Error renaming " + newName + ": " + e.getMessage());
        }
    }

    private Address labelBytes(byte[] pattern, String labelName) {
        try {
            Address a = currentProgram.getMemory().findBytes(
                currentProgram.getMinAddress(), pattern, null, true, monitor
            );
            if (a != null) {
                createLabel(a, labelName, true);
                println("[+] Labeled " + a + " -> " + labelName);
            } else {
                println("[!] Pattern not found for " + labelName);
            }
            return a;
        } catch (Exception e) {
            println("[!] Error labeling " + labelName + ": " + e.getMessage());
            return null;
        }
    }

    @Override
    public void run() throws Exception {
        // 1. Core functions (exact addresses in the handout neurostim_cli)
        renameFn(0x00401110L, "main");
        renameFn(0x00401a10L, "xdec_xor_decode");
        renameFn(0x00401e80L, "crc16_ccitt");
        renameFn(0x004020c0L, "phex_print_hex");
        renameFn(0x00402210L, "xmask_sha256_ctr");
        renameFn(0x00402370L, "rx_frm_recv_frame");
        renameFn(0x004025a0L, "tx_frm_send_frame");

        // 2. Find mk_tag via XREFs to xdec (excluding tx_frm and rx_frm)
        for (Reference ref : getReferencesTo(toAddr(0x00401a10L))) {
            Function caller = getFunctionContaining(ref.getFromAddress());
            if (caller != null) {
                String n = caller.getName();
                if (!n.equals("tx_frm_send_frame") && !n.equals("rx_frm_recv_frame") && !n.equals("mk_tag_schnorr_hash")) {
                    caller.setName("mk_tag_schnorr_hash", SourceType.USER_DEFINED);
                    println("[+] Found & renamed " + caller.getEntryPoint() + " -> mk_tag_schnorr_hash");
                }
            }
        }

        // 3. Find pblk via XREFs to phex (excluding main)
        for (Reference ref : getReferencesTo(toAddr(0x004020c0L))) {
            Function caller = getFunctionContaining(ref.getFromAddress());
            if (caller != null) {
                String n = caller.getName();
                if (!n.equals("main") && !n.equals("pblk_print_divisor")) {
                    caller.setName("pblk_print_divisor", SourceType.USER_DEFINED);
                    println("[+] Found & renamed " + caller.getEntryPoint() + " -> pblk_print_divisor");
                }
            }
        }

        // 4. Label XOR-obfuscated .rodata constants (M0..M3) and SHA-256 KT table
        labelBytes(new byte[]{0x0C, 0x11, 0x71, 0x43}, "M0_magic_NS3_01_xor_0x42");
        labelBytes(new byte[]{0x58, 0x51, 0x55, 0x11, 0x4F, 0x55, 0x5B, 0x11, 0x4A, 0x0D}, "M1_dmi_sig_v1_xor_0x3c");
        labelBytes(new byte[]{0x3E, 0x37, 0x33, 0x77, 0x3D, 0x68, 0x77, 0x3D, 0x28, 0x3B, 0x34, 0x2E, 0x77, 0x2C, 0x6B}, "M2_dmi_g2_grant_v1_xor_0x5a");
        labelBytes(new byte[]{0x0A, 0x03, 0x07, 0x43, 0x09, 0x5C, 0x43, 0x1D, 0x0B, 0x02, 0x08, 0x1A, 0x0B, 0x1D, 0x1A, 0x43, 0x18, 0x5F}, "M3_dmi_g2_selftest_v1_xor_0x6e");

        Address kt = labelBytes(
            new byte[]{(byte)0x98, 0x2F, (byte)0x8A, 0x42, (byte)0x91, 0x44, 0x37, 0x71},
            "SHA256_KT_table"
        );
        if (kt != null) {
            for (Reference ref : getReferencesTo(kt)) {
                Function caller = getFunctionContaining(ref.getFromAddress());
                if (caller != null && caller.getName().startsWith("FUN_")) {
                    caller.setName("sha256_compress_hblk", SourceType.USER_DEFINED);
                    println("[+] Found & renamed " + caller.getEntryPoint() + " -> sha256_compress_hblk");
                }
            }
        }

        // 5. Label hex alphabet & find to_hex
        Address hx = labelBytes("0123456789abcdef".getBytes("ASCII"), "HEX_ALPHABET");
        if (hx != null) {
            for (Reference ref : getReferencesTo(hx)) {
                Function caller = getFunctionContaining(ref.getFromAddress());
                if (caller != null && caller.getName().startsWith("FUN_")) {
                    caller.setName("to_hex", SourceType.USER_DEFINED);
                    println("[+] Found & renamed " + caller.getEntryPoint() + " -> to_hex");
                }
            }
        }

        println("[*] Done! Open 'main' in Decompiler to read the clean code.");
    }
}
