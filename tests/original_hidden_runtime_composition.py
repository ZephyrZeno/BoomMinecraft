"""One link must preserve both original and generated runtime directory updates."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import unittest


spec = importlib.util.spec_from_file_location(
    'composition', Path(__file__).resolve().parents[1] / 'scripts/original-hidden-runtime-composition.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


def ref(name):
    return dict(path=name, digest=dict(size=len(name), sha256=hashlib.sha256(name.encode()).hexdigest()))


def unit(role, tag, old=None):
    assembly = ref(tag + '.asm')
    return dict(role=role, assembly=assembly, object=ref(tag + '.obj'),
                canonical_assembly=dict(assembly, path=tag + '-again.asm'),
                canonical_object=ref(tag + '-again.obj'), complete_COFF_equal=True,
                previous=old['object'] if old else None,
                original_assembly=old['assembly'] if old else None)


class Composition(unittest.TestCase):
    def setUp(self):
        owners = {r: unit(r, 'base-' + r) for r in (*C.SHARED, 'diagnostics', 'classes')}
        build = dict(namespace=ref('previous'), objects=[u['object'] for u in owners.values()])
        reader = [unit(k, 'reader-' + k, owners[k]) for k in (*C.SHARED, 'diagnostics')]
        reader.append(unit('reader', 'method'))
        generated = [unit('classes', 'new-classes', owners['classes']), unit('generated', 'generated')]
        members = [unit(r['role'], 'updated-' + r['role'], r) for r in reader[:2]]
        proof = dict(actual_parent=ref('parent'), verified=True, linked=False, executed=False)
        ordinary = dict(proof, namespace=ref('previous'), actual_PE=ref('pe'), units=reader,
                        all_imports_resolved=True)
        expansion = dict(proof, namespace=ref('new'), new_units=copy.deepcopy(generated))
        self.args = [ref('parent'), build, ref('pe'), owners, ordinary, expansion, generated + members]

    def test_shared_records_reach_single_link(self):
        before = copy.deepcopy(self.args)
        result = C.compose(*self.args)
        self.assertEqual(before, self.args)
        self.assertEqual(result['added_roles'], ['generated', 'reader'])
        self.assertEqual(len(result['replaced_roles']), 4)
        self.assertFalse(result['unchanged_roles'])
        for i, role in enumerate(C.SHARED):
            intermediate = self.args[4]['units'][i]
            selected = next(u for u in result['selected_units'] if u['role'] == role)
            self.assertEqual(selected['previous'], self.args[1]['objects'][i])
            self.assertEqual(selected['intermediate_object'], intermediate['object'])
            self.assertEqual(selected['intermediate_assembly'], intermediate['assembly'])
            self.assertEqual(result['objects'][i], selected['object'])
            self.assertNotIn(intermediate['object'], result['objects'])

    def test_foreign_or_installed_inputs(self):
        for index, key, value in [(4, 'actual_PE', ref('foreign')), (4, 'actual_parent', ref('other')),
                                  (5, 'actual_parent', ref('other')), (4, 'namespace', ref('new')),
                                  (5, 'namespace', ref('previous')), (4, 'all_imports_resolved', False),
                                  (5, 'linked', True), (4, 'executed', True), (5, 'verified', False)]:
            with self.subTest(key=key, index=index):
                args = copy.deepcopy(self.args)
                args[index][key] = value
                with self.assertRaises(ValueError):
                    C.compose(*args)

    def test_stale_shared_directories(self):
        for i in range(2):
            for index in (4, 6):
                for field in ('previous', 'original_assembly', 'complete_COFF_equal',
                              'canonical_assembly', 'canonical_object'):
                    with self.subTest(index=index, field=field, role=C.SHARED[i]):
                        args = copy.deepcopy(self.args)
                        record = args[4]['units'][i] if index == 4 else args[6][2 + i]
                        if field == 'canonical_object':
                            record[field] = record['object']
                        elif field == 'complete_COFF_equal':
                            record[field] = False
                        else:
                            record[field] = ref('stale')
                        with self.assertRaises(ValueError):
                            C.compose(*args)

    def test_overlap_or_reordered_code(self):
        for change in ('missing', 'extra', 'duplicate', 'order', 'alias', 'shadow'):
            with self.subTest(change=change):
                args = copy.deepcopy(self.args)
                units = args[6]
                if change == 'missing':
                    units.pop()
                elif change == 'extra':
                    units.append(unit('diagnostics', 'unexpected'))
                elif change == 'duplicate':
                    units.append(units[-1])
                elif change == 'order':
                    units[0], units[1] = units[1], units[0]
                elif change == 'alias':
                    units[2]['object'] = args[4]['units'][1]['object']
                else:
                    args[4]['units'][-1]['role'] = 'classes'
                with self.assertRaises(ValueError):
                    C.compose(*args)


if __name__ == '__main__':
    unittest.main()
