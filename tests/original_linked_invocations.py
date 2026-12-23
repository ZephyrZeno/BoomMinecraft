"""Keep resolved and runtime receiver sets separate through native link verification."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest

import original_packed_dispatch as fixtures


_spec = importlib.util.spec_from_file_location(
    'linked_invocations', Path(__file__).resolve().parents[1] / 'scripts/original-linked-invocations.py')
LINK = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LINK)


class MixedInvocations(unittest.TestCase):
    def setUp(self):
        case = fixtures.MixedResolution()
        case.setUp()
        self.methods = [case.method]
        self.batch = case.expand()
        self.dispatch = self.batch['dispatch']
        self.table = self.dispatch['tables']['3']
        self.site, = self.dispatch['sites'].values()
        self.table.update(array_target=0, array_error=0,
                          rows=[dict(receiver=1, target=21, error=0), dict(receiver=2, target=None, error=1)])

    def extension(self):
        extra = [dict(receiver=3, target=22, error=0)]
        source = LINK.RUNTIME.EXPANDED.T.D.table_source(dict(self.table, rows=self.table['rows'] + extra))
        prefix = '.const\nALIGN 8\n'
        return dict(table_id=3, extension_rows=extra, canonical_section_alignment_and_export_prefix=prefix,
                    complete_runtime_table_Source_SHA256=sha256(source[len(prefix):].encode()).hexdigest())

    def symbols(self, extensions=None):
        linked = LINK.runtime_batch(self.batch, {} if extensions is None else extensions)
        return LINK.required_symbols(self.methods, linked)

    def test_mixed_symbols_with_array_fallback_and_error_row(self):
        label = self.site['label']
        self.assertEqual(self.symbols(), {'boom_m10', 'boom_m10_body', 'boom_m20', 'boom_m21', 'boom_m0',
                                          'boom_t1', 'boom_batch_virtual_invoke', 'boom_batch_vtable3',
                                          'boom_batch_vconstraints_' + label, label})

    def test_only_referenced_extensions_and_no_selection_mutation(self):
        original = deepcopy(self.batch)
        extensions = {'3': self.extension(), '5': {}}
        before = deepcopy(extensions)
        runtime = LINK.runtime_batch(self.batch, extensions)
        table = runtime['dispatch']['tables']['3']
        self.assertEqual(table['rows'], self.table['rows'] + extensions['3']['extension_rows'])
        self.assertEqual(self.symbols(extensions) - self.symbols(), {'boom_m22'})
        self.assertEqual(original, self.batch)
        self.assertEqual(extensions, before)

    def test_no_default_method_on_array_failure(self):
        self.table.update(array_target=None, array_error=1)
        self.assertNotIn('boom_m0', self.symbols())

    def test_constraint_type_zero_is_a_symbol(self):
        self.site['dispatch']['receiver_constraint'] = 0
        self.assertTrue({'boom_t0', 'boom_t1'} <= self.symbols())

    def test_extension_applied_to_different_table(self):
        self.assertRaisesRegex(ValueError, 'table identity', self.symbols, {'3': dict(self.extension(), table_id=9)})

    def test_modified_original_error_row(self):
        ext = self.extension()
        self.table['rows'][1]['error'] = 2
        self.assertRaisesRegex(ValueError, 'dispatch data changed', self.symbols, {'3': ext})

    def test_modified_extension_method(self):
        ext = self.extension()
        ext['extension_rows'][0]['target'] = 21
        self.assertRaisesRegex(ValueError, 'dispatch data changed', self.symbols, {'3': ext})

    def test_missing_constraint(self):
        del self.site['dispatch']['symbolic_owner']
        self.assertRaisesRegex(ValueError, 'receiver constraint', self.symbols)

    def test_missing_dispatch_position(self):
        self.dispatch['positions'].clear()
        self.assertRaisesRegex(ValueError, 'Dispatch positions', self.symbols)

    def test_incorrect_direct_target(self):
        self.batch['steps'][0]['label'] = 'boom_m21'
        self.assertRaisesRegex(ValueError, 'direct call label', self.symbols)

    def test_redefined_table(self):
        self.table['id'] = 4
        self.assertRaisesRegex(ValueError, 'table key', self.symbols)

    def test_inconsistent_dispatch_declaration(self):
        self.table['resolved_method'] = 20
        self.assertRaisesRegex(ValueError, 'identity mismatch', self.symbols)

    def test_unreferenced_table(self):
        self.dispatch['tables']['4'] = dict(self.table, id=4)
        self.assertRaisesRegex(ValueError, 'table set', self.symbols)

    def test_missing_receiver_target_rejected_before_reading_image(self):
        symbols = dict.fromkeys(self.symbols() - {'boom_m21'}, 1)
        self.assertRaisesRegex(ValueError, 'boom_m21', LINK.verify, None, symbols, None, self.methods, self.batch)


class DirectInvocations(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.DirectResolution()
        self.case.setUp()
        self.case.symbols.update(boom_m10=90)

    def verify(self):
        c = self.case
        batch = LINK.runtime_batch(c.expand(), {'3': {}})
        return LINK.verify(c.image, c.symbols, c.coff, [c.method], batch)

    def test_no_virtual_helper_or_tables(self):
        result = self.verify()
        self.assertEqual(result['required_symbol_count'], 3)
        self.assertEqual(result['adapters'], [])
        self.assertEqual(result['table_counts'], {})
        self.assertEqual(result['direct'][0]['call_RVA'], 108)
        self.assertFalse(result['execution_inferred'])

    def test_missing_entry_even_if_body_is_present(self):
        del self.case.symbols['boom_m10']
        self.assertRaisesRegex(ValueError, 'boom_m10', self.verify)

    def test_incorrect_call_target_in_image(self):
        self.case.symbols['boom_m20'] += 1
        self.assertRaisesRegex(ValueError, 'linked call', self.verify)


if __name__ == '__main__':
    unittest.main()
