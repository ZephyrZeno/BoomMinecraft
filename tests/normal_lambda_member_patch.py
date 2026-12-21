"""Member assembly patches must reproduce the checked writer, including imports."""
import copy
import json
import unittest

import derived_class_members_source as fixture
from management_library import load


M = load('normal-lambda-member-patch')


def inputs():
    sources = fixture.sources()
    sources['MHCT'] = 'EXTERN boom_m20:PROC\n' + sources['MHCT']
    for kind in ('NMTH', 'MHRM'):
        sources[kind] = sources[kind].replace('END\n', '.code\nother PROC\n ret\nother ENDP\nEND\n')
    return sources


class MemberPatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = inputs()
        cls.model = fixture.project(sources=cls.sources)
        cls.cache = json.loads(json.dumps(M.project(cls.model, cls.sources)))['components']

    def test_canonical_writer_and_inverse(self):
        writer, _ = M.PREFIX.project(M.MEMBERS.append_assemblies)
        full, _ = writer(self.model, self.sources)
        for kind, base in self.sources.items():
            with self.subTest(kind=kind):
                rendered = M.materialize(kind, base, self.cache[kind])
                expected = M.FORMAT.wrap(full[kind])[0] if kind == 'MHRM' else full[kind]
                self.assertEqual(rendered, expected)
                self.assertEqual(M.restore(kind, rendered, self.cache[kind]), base)
                if kind == 'MHCT':
                    self.assertTrue(rendered.startswith('EXTERN boom_m20:PROC\n'))
                    self.assertIn('EXTERN boom_m60:PROC\n', rendered)

    def test_repeated_operand_lines_and_restoration(self):
        base = self.sources['MHRM']
        line = ' DWORD ' + ','.join(str(i) for i in range(24)) + '\n'
        sources = dict(self.sources, MHRM=base.replace(' DWORD 0\nALIGN 8\n', line * 2 + 'ALIGN 8\n'))
        cache = M.project(fixture.project(sources=sources), sources)['components']['MHRM']
        rendered = M.materialize('MHRM', sources['MHRM'], cache)
        self.assertGreaterEqual(cache['format']['wrapped_lines'], 2)
        self.assertNotIn(line, rendered)
        self.assertEqual(M.restore('MHRM', rendered, cache), sources['MHRM'])

    def test_source_drift_before_or_after(self):
        for kind, base in self.sources.items():
            recipe = self.cache[kind]
            self.assertRaises(ValueError, M.materialize, kind, base + '\n', recipe)
            self.assertRaises(ValueError, M.restore, kind, M.materialize(kind, base, recipe) + '\n', recipe)
            self.assertRaises(ValueError, M.materialize, kind, base, self.cache[
                'MHCT' if kind != 'MHCT' else 'NMTH'])

    def test_metadata_and_code_guards(self):
        recipe = copy.deepcopy(self.cache['MHRM'])
        recipe['format']['interface_holders'] += 1
        self.assertRaises(ValueError, M.materialize, 'MHRM', self.sources['MHRM'], recipe)
        self.assertRaises(ValueError, M._check_code, 'MHCT', 'x', 'x\n.code\n')
        before = self.sources['NMTH']
        self.assertRaises(ValueError, M._check_code, 'NMTH', before, before.replace(' ret', ' nop', 1))
        self.assertRaises(ValueError, M._check_code, 'NMTH', before, '.const\n.code\n' + before)

    def test_changed_edit_ranges_and_results(self):
        for key, value in [('offset', -1), ('offset', True), ('offset', 2**30),
                           ('before', 'stale'), ('after', 'different')]:
            recipe = copy.deepcopy(self.cache['MHCT'])
            recipe['patch']['edits'][0][key] = value
            self.assertRaises(ValueError, M.materialize, 'MHCT', self.sources['MHCT'], recipe)

    def test_mixed_inserts_deletes_and_replacements(self):
        before = 'abcd-efgh'
        edits = [dict(at=i, old=a, new=b, label='edit') for i, a, b in
                 [(0, 'ab', ''), (2, '', 'XYZ'), (3, 'd-', '0'), (9, '', 'tail')]]
        after, proof = M.MEMBERS._apply(before, edits)
        patch = M._encode(before, after, proof)
        self.assertEqual(M._apply(before, patch), 'XYZc0efghtail')
        self.assertEqual(M._apply(after, patch, reverse=True), before)
        patch['edits'][1]['offset'] = 1
        self.assertRaises(ValueError, M._apply, before, patch)
        proof['edits'][0]['old_SHA256'] = '0' * 64
        self.assertRaises(ValueError, M._encode, before, after, proof)

    def test_incomplete_or_changed_inputs(self):
        self.assertRaises(ValueError, M.project, self.model, {'MHCT': self.sources['MHCT']})
        self.assertRaises(ValueError, M.project, self.model, dict(self.sources, NMTH=';' + self.sources['NMTH']))
