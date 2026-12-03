#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check guarded runtime mutations without building or loading BPF programs."""

import ast
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RuntimeAblationTest(unittest.TestCase):
    def test_mutations_match_current_source(self):
        tree = ast.parse((ROOT / 'scripts/runtime-ablation.py').read_text())
        variants = {target.id: ast.literal_eval(node.value) for node in ast.walk(tree)
                    if isinstance(node, ast.Assign) for target in node.targets
                    if isinstance(target, ast.Name) and target.id in ('kernel_variants', 'removals')}
        replace = runpy.run_path(str(ROOT / 'scripts/ablation.py'))['replace']
        mutations = [(name, 'control/kern/tproxy.c', old, new)
                     for name, (old, new, _, _) in variants['kernel_variants'].items() if old is not None]
        mutations.extend((name, path, old, new)
                         for name, (path, old, new, *_) in variants['removals'].items())
        for name, path, old, new in mutations:
            with self.subTest(variant=name):
                source = (ROOT / path).read_text()
                mutated = replace(source, old, new, context=name)
                self.assertNotEqual(mutated, source)
                self.assertNotIn(old, mutated)


if __name__ == '__main__':
    unittest.main()
