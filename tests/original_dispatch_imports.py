"""Original dispatch source replay for independent methods and shared CP entries."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location('imported_dispatch', ROOT / 'scripts/original-dispatch-imports.py')
API = module_from_spec(spec)
spec.loader.exec_module(API)


class DispatchImports(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.label = label = 'boom_batch_call_5_1_185'
        code = bytes.fromhex('2a b90001 0100 57 2a b90001 0100 b0')
        method = dict(UID=9, Class=5, Class_SHA256='a'*64, Code_hex=code.hex(),
                      emitted_PCs=[0, 1, 6, 7, 8, 13], Code_SHA256=sha256(code).hexdigest())
        common = dict(verified=True, linked=False, executed=False, actual_build='build', actual_PE='image')
        site = dict(caller=9, site=label, table=12, member=dict(descriptor='()LItem;'),
                    site_selected=False, table_selected=False, error_rows=[])
        self.request = dict(common, compiler_requests=[dict(method_id=9)], dispatch_rows_pruned=False,
                            virtual_sites=[dict(site, PC=1), dict(site, PC=8)])
        self.replay = dict(common, original_methods=[method], failed_methods=[])
        self.machine = dict(common, units=[dict(UID=9, imports=[label], complete_COFF_equal=True)],
                            absent_imports=[label, 'boom_class77'], complete_COFF_equal=True)
        self.selected = dict(selected_dispatch_tables={}, selected_dispatch_sites={})
        row = dict(label=label, dispatch=dict(interface=True, symbolic_owner=2, receiver_constraint=3),
                   class_sha256=method['Class_SHA256'], caller_methods=[9], table=12, resolved_method=20,
                   caller_class=5, constant=1, opcode=185, descriptor='()LItem;', diagnostic=None, assembly_unit=0)
        self.table = dict(id=12, interface=True, resolved_method=20, array_target=None, array_error=13,
                          diagnostic=None, assembly_unit=0, rows=[dict(receiver=11, target=10, error=0)])
        with ZipFile(root/'dispatch.zip', 'w') as archive:
            archive.writestr('sites.jsonl', json.dumps(row))
            archive.writestr('tables.jsonl', json.dumps(self.table))
        self.file = root/'unit.asm'
        self.file.write_text(API.SOURCE.D.table_source(self.table) + API.SOURCE.D.constraint_source(row)
                             + '.code\n' + label + ' PROC\n lea r8,boom_batch_vtable12\n'
                             + ' lea r9,boom_batch_vconstraints_' + label + '\n jmp boom_batch_virtual_invoke\n'
                             + label + ' ENDP\nEND\n', encoding='ascii')
        self.contract = dict(index=API.SOURCE.A.artifact(root/'dispatch.zip'),
                             units=[dict(assembly=API.SOURCE.A.artifact(self.file))])

    def project(self):
        return API.project(self.contract, self.selected, self.request, self.replay, self.machine,
                           checked=API.SOURCE.A.checked)

    def tables(self, result):
        sources = SimpleNamespace(summary=dict(dispatch=self.contract))
        return API.project_tables(sources, self.selected, result, {}, {}, checked=API.SOURCE.A.checked)

    def test_shared_site_and_generated_receivers(self):
        result = self.project()
        self.assertEqual(result['calls'], 2)
        self.assertEqual(result['exports'], [self.label])
        self.assertEqual(result['assembly'].count(' PROC\n'), 1)
        self.assertEqual(result['data_imports'], ['boom_t2', 'boom_t3'])
        rows = {'12': [dict(receiver=19, target=30, error=0)]}
        with patch.object(API.DISPATCH, '_new_interfaces', return_value=(rows, [])):
            tables = self.tables(result)
        self.assertEqual(tables['original_rows'], 1)
        self.assertEqual(tables['generated_receiver_count'], 1)
        self.assertEqual(tables['imports'], ['boom_m10', 'boom_m30'])
        self.assertIn(' DWORD 19,0\n QWORD OFFSET boom_m30', tables['assembly'])
        self.assertFalse(tables['receiver_pruning'] or tables['linked'] or tables['executed'])

    def test_retained_table_is_never_emitted_twice(self):
        self.selected['selected_dispatch_tables']['12'] = deepcopy(self.table)
        for row in self.request['virtual_sites']:
            row['table_selected'] = True
        result = self.project()
        tables = self.tables(result)
        self.assertEqual(tables['retained_tables'], [12])
        self.assertIsNone(tables['assembly'])
        self.selected['selected_dispatch_tables']['12']['rows'].clear()
        self.assertRaises(ValueError, self.project)
        self.assertRaises(ValueError, self.tables, result)

    def test_unknown_or_duplicate_instruction(self):
        for pc in (0, 1, 9):
            self.request['virtual_sites'][1]['PC'] = pc
            self.assertRaises(ValueError, self.project)

    def test_direct_interface_walk_has_no_virtual_sites(self):
        self.request['verified_interface_calls'] = [
            dict(row, groups={10: [11]}) for row in self.request['virtual_sites']]
        self.request['virtual_sites'] = []
        before = deepcopy(self.request)
        result = self.project()
        self.assertEqual(result['calls'], 2)
        self.assertEqual(result['exports'], [self.label])
        self.assertEqual(self.request, before)

    def test_overlapping_walks_must_agree_at_each_pc(self):
        rows = self.request['verified_interface_calls'] = [
            dict(row, groups={'10': [11]}) for row in self.request['virtual_sites']]
        self.assertEqual(self.project()['calls'], 2)
        for change in (dict(table=13), dict(groups={'10': []}), dict(groups={'10': [99]}),
                       dict(groups={10: [11], '10': [11]}), dict(PC=8)):
            with self.subTest(change=change), patch.dict(rows[0], change):
                self.assertRaises(ValueError, self.project)

    def test_one_missing_use_of_a_shared_adapter(self):
        self.request['virtual_sites'].pop()
        self.assertRaisesRegex(ValueError, 'coverage', self.project)

    def test_wrong_context_or_already_selected(self):
        baseline = deepcopy(self.request)
        for change in (dict(table=42), dict(table_selected=True), dict(site_selected=True),
                       dict(caller=10), dict(error_rows=[dict(receiver=1)])):
            self.request = deepcopy(baseline)
            self.request['virtual_sites'][0].update(change)
            self.assertRaises(ValueError, self.project)

    def test_missing_object_or_changed_bytecode(self):
        self.machine['units'][0]['imports'] = []
        self.assertRaises(ValueError, self.project)
        self.machine['units'][0]['imports'] = [self.label]
        self.replay['original_methods'][0]['Code_hex'] = 'b1'
        self.assertRaises(ValueError, self.project)

    def test_object_from_different_image(self):
        self.machine['actual_build'] = 'different-build'
        self.assertRaises(ValueError, self.project)

    def test_mismatched_cached_instructions(self):
        self.file.write_text(self.file.read_text().replace('lea r9,', 'lea rcx,'), encoding='ascii')
        self.contract['units'][0]['assembly'] = API.SOURCE.A.artifact(self.file)
        self.assertRaisesRegex(ValueError, 'Different original dispatch adapter', self.project)

    def test_new_table_requires_every_original_row(self):
        result = self.project()
        result['tables']['12']['rows'].clear()
        self.assertRaisesRegex(ValueError, 'Different original receiver table', self.tables, result)


if __name__ == '__main__':
    unittest.main()
