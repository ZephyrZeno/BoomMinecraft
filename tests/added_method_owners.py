"""Link-time method ownership checks across original methods and generated code."""
import unittest

from management_library import load


CHECK = load('added-method-owners')
HELPER = 'boom_java_check_deep_stack'


class AddedMethods(unittest.TestCase):
    def setUp(self):
        self.objects = {}
        self.units = [self.unit('original', [0, 15]), self.unit('generated', [16]),
                      self.unit('roots', [])]

    def unit(self, name, ids):
        symbols = {f'boom_m{i}{part}' for i in ids for part in ('', '_body')}
        symbols.add('boom_metadata_' + name)
        self.objects[name + '.raw'] = (symbols.copy(), {'boom_heap_ptr'})
        for tag in (name, name + '.second'):
            self.objects[tag] = (symbols.copy(), {'boom_heap_ptr'} | ({HELPER} if ids else set()))
        row = dict(role=name, previous=None, object=dict(path=name), complete_COFF_equal=True,
                   canonical_object=dict(path=name + '.second'))
        if ids:
            row.update(raw_object=dict(path=name + '.raw'), policy=dict(sites=len(ids)))
        return row

    def verify(self, original=(0, 15), generated=(16,)):
        return CHECK.verify(self.units, original, generated, checked=lambda ref: ref['path'],
                            link_symbols=self.objects.__getitem__, stack_helper=HELPER)

    def test_mixed_batch(self):
        result = self.verify()
        self.assertEqual(result['sites'], 3)
        self.assertEqual(result['sites_by_role'], {'original': 2, 'generated': 1, 'roots': 0})
        self.assertEqual(len(result['required_owners']), 6)
        for name in ('boom_m16', 'boom_m16_body'):
            self.assertEqual(result['required_owners'][name], self.units[1]['object'])

    def test_original_only(self):
        self.units.pop(1)
        self.assertEqual(self.verify(generated=())['sites'], 2)

    def test_sentinel_duplicate_and_boolean_ids(self):
        for values in ((True, 15), (-1, 15), (0, 0xffffffff), (0, 15, 15)):
            with self.subTest(values=values):
                self.assertRaisesRegex(ValueError, 'method ID', self.verify, values)

    def test_overlapping_ids(self):
        self.assertRaisesRegex(ValueError, 'disjoint', self.verify, (0, 15, 16))

    def test_missing_method(self):
        self.assertRaisesRegex(ValueError, 'Missing', self.verify, (0, 15, 18))

    def test_prior_diagnostic_cannot_supply_a_method(self):
        self.units[0]['previous'] = dict(path='diagnostic')
        self.assertRaisesRegex(ValueError, 'distinct', self.verify)

    def test_duplicated_method(self):
        self.units.append(self.unit('duplicate', [15]))
        self.assertRaisesRegex(ValueError, 'Duplicate method owner', self.verify)

    def test_entry_without_body(self):
        for name in ('original', 'original.second'):
            self.objects[name][0].remove('boom_m15_body')
        self.assertRaisesRegex(ValueError, 'Unpaired', self.verify)

    def test_unexpected_generated_method(self):
        self.assertRaisesRegex(ValueError, 'unexpected', self.verify, (0, 15), (17,))

    def test_guard_count(self):
        self.units[0]['policy']['sites'] = 1
        self.assertRaisesRegex(ValueError, 'Stack guard', self.verify)

    def test_unguarded_generated_code(self):
        for name in ('generated', 'generated.second'):
            self.objects[name][1].remove(HELPER)
        self.assertRaisesRegex(ValueError, 'Stack guard', self.verify)

    def test_extra_import_on_guarded_object(self):
        for name in ('original', 'original.second'):
            self.objects[name][1].add('other')
        self.assertRaisesRegex(ValueError, 'Stack projection', self.verify)

    def test_pair_diverges(self):
        self.objects['generated.second'][0].clear()
        self.assertRaisesRegex(ValueError, 'different linkage', self.verify)

    def test_reused_pair(self):
        self.units[0]['canonical_object'] = dict(path='ORIGINAL')
        self.assertRaisesRegex(ValueError, 'independent', self.verify)
