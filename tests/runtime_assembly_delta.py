"""Byte-exact replay tests for runtime table assembly."""
import copy
import importlib.util
import json
from pathlib import Path
import random
import unittest


spec = importlib.util.spec_from_file_location(
    'runtime_delta', Path(__file__).resolve().parents[1] / 'scripts/runtime-assembly-delta.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class RuntimeAssemblyDelta(unittest.TestCase):
    role = 'contiguous-frames'

    def replay(self, old, new):
        recipe = json.loads(json.dumps(D.encode(self.role, old, new)))
        self.assertEqual(D.apply(self.role, old, recipe), new)
        self.assertEqual(D.apply(self.role, new, recipe, reverse=True), old)
        return recipe

    def test_sparse_changes_across_repeated_tables(self):
        rows = ' QWORD OFFSET boom_m42\n' * 8000
        old = ' DWORD 9\n' + rows + ' DWORD 31\n' + rows + 'END\n'
        new = 'EXTERN boom_m51:PROC\n DWORD 10\n' + rows + ' DWORD 32\n' + rows + ' QWORD 0\nEND\n'
        patch = self.replay(old, new)
        self.assertLess(len(json.dumps(patch)), 2048)
        self.assertGreaterEqual(len(patch['edits']), 3)

    def test_prefix_tail_and_complete_replacement(self):
        for old, new in [('p' * 90, 'prefix' + 'p' * 90), ('a' * 81, 'a' * 80),
                         ('a' * 65536, 'a' * 65536 + 'b'), ('END', 'end\n')]:
            self.replay(old, new)
            self.replay(new, old)

    def test_line_endings_and_non_ascii(self):
        a = '; 字段\r\n' + ' db 0\r\n' * 99
        b = '; 记录\r\n' + ' db 0\r\n' * 99 + 'END\r\n'
        p = self.replay(a, b)
        self.assertEqual(p['result']['size'], len(b.encode('utf-8')))
        with self.assertRaises(ValueError):
            D.apply(self.role, a.replace('\r\n', '\n'), p)

    def test_deterministic_mixed_edits(self):
        rng = random.Random(1440)
        old = ''.join(' DWORD %s\n' % n for n in range(600))
        for _ in range(30):
            new = old
            for _ in range(8):
                index = rng.randrange(len(new))
                new = new[:index] + 'x' * rng.randrange(100) + new[index + rng.randrange(60):]
            self.replay(old, new)

    def test_reject_changed_source_or_wrong_role(self):
        old, new = ' DWORD 0\n', ' DWORD 1\n'
        patch = self.replay(old, new)
        for role, text, reverse in [('runtime-globals', old, False), (self.role, old + ' ', False),
                                    (self.role, old, True), (self.role, new + ' ', True)]:
            with self.assertRaises(ValueError):
                D.apply(role, text, patch, reverse=reverse)

    def test_reject_invalid_edit_spans(self):
        old = 'A' * 256
        p = self.replay(old, 'Z' + old)
        for invalid in (False, -1, '1', 257):
            broken = copy.deepcopy(p)
            broken['edits'][0]['offset'] = invalid
            with self.assertRaises(ValueError):
                D.apply(self.role, old, broken)
        p['edits'].append(dict(offset=0, before='A', after='0'))
        p['edits'].append(dict(offset=0, before='A', after='1'))
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            D.apply(self.role, old, p)

    def test_reject_tampered_output_and_reverse_source(self):
        p = self.replay('abc', 'xyz')
        for key, source, reverse in [('after', 'abc', False), ('before', 'xyz', True)]:
            broken = copy.deepcopy(p)
            broken['edits'][0][key] += '!'
            with self.assertRaisesRegex(ValueError, 'output'):
                D.apply(self.role, source, broken, reverse=reverse)

    def test_reject_unchanged_or_unknown_schema(self):
        with self.assertRaises(ValueError):
            D.encode(self.role, 'END', 'END')
        patch = self.replay('END', 'END\n')
        for changed in (dict(patch, schema='other'), dict(patch, edits=[]), dict(patch, unknown=42)):
            with self.assertRaises(ValueError):
                D.apply(self.role, 'END', changed)


class RuntimeDeltaSeries(unittest.TestCase):
    def setUp(self):
        self.role = 'runtime-rows'
        self.base = 'rows DWORD 1\n' + ' QWORD 0\n' * 60 + 'END\n'
        self.installed = self.base.replace('DWORD 1', 'DWORD 2').replace('END', ' QWORD 23\nEND')
        self.patch = D.encode(self.role, self.base, self.installed)

    def test_two_updates_keep_stable_base_and_immediate_rollback(self):
        target = self.installed.replace('DWORD 2', 'DWORD 3').replace('END', ' QWORD 42\nEND')
        step, retained = D.advance(self.role, self.base, self.patch, self.installed, target)
        self.assertEqual(D.apply(self.role, self.installed, step), target)
        self.assertEqual(D.apply(self.role, target, step, reverse=True), self.installed)
        self.assertEqual(D.apply(self.role, self.base, retained), target)
        self.assertEqual(D.apply(self.role, target, retained, reverse=True), self.base)

    def test_multiple_generations_do_not_depend_on_prior_outputs(self):
        current, patch = self.installed, self.patch
        for index in range(8):
            target = current.replace('END', f' QWORD {index}\nEND')
            _, patch = D.advance(self.role, self.base, patch, current, target)
            current = target
        self.assertEqual(D.apply(self.role, self.base, json.loads(json.dumps(patch))), current)

    def test_return_to_base_retains_only_rollback(self):
        step, retained = D.advance(self.role, self.base, self.patch, self.installed, self.base)
        self.assertIsNone(retained)
        self.assertEqual(D.apply(self.role, self.base, step, reverse=True), self.installed)

    def test_changed_installed_input_rejected(self):
        with self.assertRaisesRegex(ValueError, 'installed assembly'):
            D.advance(self.role, self.base, self.patch, self.installed + ' ', self.base)

    def test_different_role_rejected(self):
        with self.assertRaises(ValueError):
            D.advance('runtime-globals', self.base, self.patch, self.installed, self.base)

    def test_corrupt_prior_patch_rejected(self):
        self.patch['edits'][0]['after'] += ' '
        with self.assertRaises(ValueError):
            D.advance(self.role, self.base, self.patch, self.installed, self.base)
