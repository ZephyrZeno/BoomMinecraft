"""Exercise the source-to-PE checks for shared bound receiver references."""
from copy import deepcopy
from struct import pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_package_lambda import ROOT, load


M = load('bound_factory_linked', ROOT / 'scripts/original-bound-factory-linked.py')


class BoundLink(unittest.TestCase):
    def setUp(self):
        self.data = bytearray(768)
        base = 0x140000000
        self.flags = 0x20000000
        self.image = SimpleNamespace(
            base=base, at=lambda pos, size: self.data[pos:pos + size],
            virtual_section=lambda pos, size: dict(flags=self.flags if pos >= 512 else 0))
        self.symbols = dict(boom_layout11=64, boom_batch_field_records=112, boom_batch_field_record5=200,
                            boom_class11=256, boom_lambda_failure_root11=360, boom_runtime_type_map=392,
                            boom_field_map5=544, boom_field_address=640)
        pack_into('<IIQII', self.data, 64, 0x4f424a43, 2, 8, 1, 1)
        pack_into('<Q', self.data, 152, base + 200)
        pack_into('<6IQ2I', self.data, 200, 0x464d4150, 1, 1, 8, 1, 0, base + 232, 11, 0)
        pack_into('<4IQ2I4Q', self.data, 256, 0x434c4153, 2, 0, 0, base + 512, 11, 0, 0, 0, 0, base + 360)
        self.data[544:563] = bytes.fromhex('4c8d05 a1feffff 4c8d0d 5affffff e9 4d000000')
        label = 'factory'
        thunk = 'boom_generated_virtual_dispatch_50'
        positions = [(21, 4), (21, 20), (22, 2)]
        contract = dict(binding_label=label, captures=['LA;'], invocation=dict(receiver_source='capture0'),
                        implementation_member=dict(method=50),
                        source_instructions=[dict(method=uid, pc=pc) for uid, pc in positions])
        contract['source_instruction'] = contract['source_instructions'][0]
        self.record = dict(contract=contract, class_id=11, type_id=11, object_constructor=dict(method=13),
                           layout=dict(reference_prefix=1, payload_bytes=8, fields=[
                               dict(id=5, descriptor='LA;', offset=0, reference=True, storage_bytes=8)]),
                           methods=[dict(id=i) for i in (61, 62, 63)])
        table = dict(resolved_method=50, rows=[dict(receiver=12, target=50), dict(receiver=19, target=51)])
        self.request = dict(factory_only=True, compiler_requests=[], retained_implementation_ids=[50],
                            factory_contracts=[deepcopy(contract)], factory_labels=[label],
                            factory_dispatch_tables=[deepcopy(table)])
        self.plan = dict(receivers=[11], package_dispatch={thunk: table},
                         targets=[[61, 'boom_m13'], [62, 'boom_m61'], [63, thunk]],
                         sites=[dict(caller=uid, PC=pc, end_PC=pc + 5, factory=62, label=label)
                                for uid, pc in positions])
        self.calls = [dict(caller=uid, PC=pc, opcode=186, label=label) for uid, pc in positions]

    def verify(self):
        with patch.object(M.CALLBACK, 'verify', return_value={'verified': True}) as check:
            result = M.verify(self.image, self.symbols, self.request, self.record, self.plan, self.calls, {})
            check.assert_called_once_with(self.image, self.symbols, self.plan, self.calls, {})
            return result

    def test_shared_sites_in_two_methods(self):
        result = self.verify()
        self.assertEqual(result['capture_layout'], dict(layout=64, field=200, slot=152, descriptor=256))
        self.assertEqual(result['field_map_RVA'], 544)
        self.assertFalse(result['execution_inferred'])

    def test_single_instruction_without_shared_constant(self):
        self.record['contract'].pop('source_instructions')
        self.request['factory_contracts'] = [deepcopy(self.record['contract'])]
        self.plan['sites'] = self.plan['sites'][:1]
        self.calls = self.calls[:1]
        self.assertEqual(self.verify()['field_map_RVA'], 544)

    def test_changed_primary_site(self):
        contract = self.record['contract']
        contract['source_instruction'] = contract['source_instructions'][1]
        self.request['factory_contracts'] = [deepcopy(contract)]
        self.assertRaises(ValueError, self.verify)

    def test_original_site_missing_from_both_proofs(self):
        self.plan['sites'].pop()
        self.calls.pop()
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_actual_call(self):
        self.calls[0] = self.calls[1]
        self.assertRaises(ValueError, self.verify)

    def test_different_factory(self):
        self.plan['sites'][1]['factory'] = 61
        self.assertRaises(ValueError, self.verify)

    def test_wrong_span(self):
        self.plan['sites'][1]['end_PC'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_missing_override(self):
        next(iter(self.plan['package_dispatch'].values()))['rows'].pop()
        self.assertRaises(ValueError, self.verify)

    def test_direct_target_instead_of_virtual_call(self):
        self.plan['targets'][-1][-1] = 'boom_m50'
        self.assertRaises(ValueError, self.verify)

    def test_field_not_in_gc_prefix(self):
        self.record['layout']['reference_prefix'] = 0
        self.assertRaises(ValueError, self.verify)

    def test_wrong_linked_slot_owner_or_failure_cell(self):
        for offset in (152, 232, 312):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_accessor_relocations(self):
        for offset in (547, 554, 559):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_writable_code(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)
