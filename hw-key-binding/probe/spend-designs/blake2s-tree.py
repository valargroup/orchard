#!/usr/bin/env python3
"""Add the BLAKE2s recovery-tree probe to a probe worktree. With
RECOVERY_TREE_HASH=blake2s the recovery tree is hashed with BLAKE2s in the
circuit and in the native tree. Usage: blake2s-tree.py <worktree>"""
import pathlib, shutil, sys

root = pathlib.Path(sys.argv[1])
here = pathlib.Path(__file__).parent
proof = root / "src/circuit/recovery/proof"
shutil.copy(here / "blake2s_probe.rs", proof / "blake2s_probe.rs")

def edit(path, pairs):
    text = path.read_text()
    for old, new in pairs:
        if new in text:
            continue
        assert text.count(old) == 1, (path, old, text.count(old))
        text = text.replace(old, new)
    path.write_text(text)

edit(root / "src/circuit/recovery/proof.rs", [
    ("mod binary;\n", "mod binary;\npub(super) mod blake2s_probe;\n"),
    ("if key.key_digest() != KEY_DIGEST {", "if key.key_digest() != KEY_DIGEST && !blake2s_probe::swapped() {"),
])

edit(root / "src/circuit/recovery/tree.rs", [
    ("    blake3::derive_key(LEAF_CONTEXT, leaf)\n",
     "    // Sizing probe: `RECOVERY_TREE_HASH=blake2s` swaps the tree hash.\n"
     "    if super::proof::blake2s_probe::swapped() {\n"
     "        return super::proof::blake2s_probe::native_block(&super::proof::blake2s_probe::LEAF_PERSONAL, leaf);\n"
     "    }\n"
     "    blake3::derive_key(LEAF_CONTEXT, leaf)\n"),
    ("    let mut hasher = blake3::Hasher::new_derive_key(&node_context(level));\n",
     "    if super::proof::blake2s_probe::swapped() {\n"
     "        let mut block = [0; 64];\n"
     "        block[..32].copy_from_slice(&left);\n"
     "        block[32..].copy_from_slice(&right);\n"
     "        return super::proof::blake2s_probe::native_block(&super::proof::blake2s_probe::node_personal(level), &block);\n"
     "    }\n"
     "    let mut hasher = blake3::Hasher::new_derive_key(&node_context(level));\n"),
])

edit(proof / "binary.rs", [
    ("        let mut digest = derive_key_block(&mut self.circuit, LEAF_CONTEXT, &leaf)?;\n",
     "        // Sizing probe: `RECOVERY_TREE_HASH=blake2s` swaps the tree hash.\n"
     "        let swapped = super::blake2s_probe::swapped();\n"
     "        let mut digest = if swapped {\n"
     "            super::blake2s_probe::hash_block(&mut self.circuit, &super::blake2s_probe::LEAF_PERSONAL, &leaf)?\n"
     "        } else {\n"
     "            derive_key_block(&mut self.circuit, LEAF_CONTEXT, &leaf)?\n"
     "        };\n"),
    ("            digest = derive_key_block(&mut self.circuit, &node_context(level), &block)?;\n",
     "            digest = if swapped {\n"
     "                super::blake2s_probe::hash_block(&mut self.circuit, &super::blake2s_probe::node_personal(level), &block)?\n"
     "            } else {\n"
     "                derive_key_block(&mut self.circuit, &node_context(level), &block)?\n"
     "            };\n"),
])

