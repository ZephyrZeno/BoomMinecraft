"""Portable batch query tables with real Class parsing and namespace lineage."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value


API = load('mixed_query_tests_API', ROOT / 'scripts/normal-lambda-mixed-class-queries-source.py')
FIX = load('mixed_query_Class_fixture', ROOT / 'tests/named_generated_class_namespace_source.py')
LEDGER = load('mixed_query_ledger_fixture', ROOT / 'tests/normal_lambda_mixed_after_named_runtime_source.py')


class MixedQueryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup); self.folder = Path(temp.name)
        self.prefix, self.prior, self.ns = LEDGER.ledger_fixture()
        self.prior['base_prefix'] = self.file('prefix.json', (json.dumps(self.prefix) + '\n').encode())
        self.authority = dict(original_mirrors='fixture')
        self.sources = types.SimpleNamespace(base=self.prefix['base'], summary=dict(class_literals=dict(index=self.authority)))
        self.ns['new_normal_additions'] = []; self.calls = []; fid = self.prior['field_capacity']
        self.proof = dict(per_record={})
        for index in range(3):
            cid = self.prior['type_capacity'] + index; uid = self.prior['method_capacity'] + index * 3
            plan = LEDGER.contract(index == 1, 7 + index); plan['interface'].update(name='p/I', class_id=2)
            name = plan['generated_name']; fields = [('c0', 'Lp/Host;', 0x1012)] if index == 1 else []
            blob = FIX.class_bytes(name, 'java/lang/Object', 0x1030, fields,
                                   [('<init>', 0x1002), ('$capture', 0x1009), ('run', 0x1011)], ['p/I'])
            ref = self.file('lambda' + str(index) + '.class', blob)
            g = dict(type_id=cid, class_id=cid, contract=plan, class_file=ref, runtime_class_name=name.replace('/', '.'),
                     class_mirror=dict(flags=3), origin=dict(sha256=ref['digest']['sha256']), type=dict(ancestors=[0, 2, 3]),
                     methods=[dict(id=uid + i, class_id=cid) for i in range(3)],
                     layout=dict(fields=[dict(id=fid)] if fields else []))
            fid += len(fields); self.ns['new_normal_additions'].append(g)
            self.proof['per_record'][str(cid)] = dict(host_type_id=0, interface_type_id=2)
        self.ns.update(type_capacity=8, method_capacity=23, field_capacity=25, runtime_rows=8)
        self.ns['all_normal_additions'] = self.prior['all_normal_additions'] + self.ns['new_normal_additions']
        self.ns['normal_additions'] = self.ns['all_normal_additions']
        self.expected = copy.deepcopy(self.ns['new_normal_additions']); self.units = {}
        old = self.prior['type_capacity']
        for role, pool, magic, label, lines, empty in [
            ('enclosing-method-service', 'boom_enclosing_method_pool', '0454E434Dh', 'encm_rows', 3,
             ' DWORD 0,4294967295\n QWORD 0,0\n DWORD 0,0\n'),
            ('declaring-class-service', 'boom_declaring_class_pool', '044434C52h', 'dclr_rows', 4,
             ' DWORD 0,4294967295\n QWORD 0\n DWORD 0,0\n QWORD 0\n')]:
            self.unit(role, f'option casemap:none\n.const\n{pool} DWORD {magic},1,{old},32\n{label} LABEL BYTE\n' +
                      empty * old + '.code\nold_lexical PROC\n ret\nold_lexical ENDP\nEND\n')
        for role, pool, magic, rows, end, size in [
            ('class-raw-annotations-service', 'boom_class_raw_annotations_pool', '04E4E4152h', 'boom_class_raw_annotations_rows',
             'boom_class_raw_annotations_bytes LABEL BYTE\n BYTE 0\n', 64),
            ('class-permitted-subclasses-service', 'boom_class_permitted_subclasses_pool', '043535043h', 'boom_class_permitted_subclasses_rows',
             'boom_class_permitted_subclasses_ids LABEL DWORD\n DWORD 0\n', 80)]:
            self.unit(role, f'option casemap:none\n.const\n{pool} DWORD {magic},1,{size},{old}\n{rows} LABEL BYTE\n' +
                      ' DWORD 1,0\n QWORD 0\n' * old + end + '.code\nold_query PROC\n ret\nold_query ENDP\nEND\n')
        self.unit('class-interfaces-service', f'option casemap:none\n.const\nboom_class_interfaces_pool DWORD 043464943h,1,80,{old}\n'
                  ' DWORD 1,16,3,0\nboom_class_interfaces_rows LABEL BYTE\n' + ' DWORD 1,0\n QWORD 0\n' * old +
                  'boom_class_interfaces_ids LABEL DWORD\n DWORD 2\n.code\nold_interfaces PROC\n ret\nold_interfaces ENDP\nEND\n')

    def file(self, name, blob):
        p = self.folder / name; p.write_bytes(blob); return API.R.artifact(p)

    def unit(self, role, text):
        ref = self.file(role + '.asm', text.encode()); self.units[role] = dict(role=role, assembly=ref, object=ref)

    def validate(self, record, blob, cid, uid, fid):
        expected = self.expected[cid - self.prior['type_capacity']]
        API.need(record['contract'] == expected['contract'], 'Whole original static/private contract changed')
        API.need(record['type_id'] == cid and [m['id'] for m in record['methods']] == list(range(uid, uid + 3)), 'Exact method tail')
        API.need([f['id'] for f in record['layout']['fields']] == list(range(fid, fid + len(record['layout']['fields']))), 'Exact field tail')
        API.need(hashlib.sha256(blob).hexdigest() == record['origin']['sha256'], 'Exact generated Class bytes')
        self.calls.append((cid, uid, fid, record['contract']['implementation']['reference_kind']))

    def project(self):
        with patch.object(API.M, 'validator', return_value=self.validate) as validator:
            result = API.project_units(self.ns, self.proof, self.authority, self.units,
                                       sources=self.sources, prefix=self.prefix, prior=self.prior)
            validator.assert_called_once_with(self.authority, sources=self.sources)
            return result

    def test_all_five_tables_append_whole_batch_and_keep_complete_old_code(self):
        plans, model = self.project()
        self.assertEqual(tuple(p['role'] for p in plans), API.ROLES)
        self.assertEqual(model['mixed_rule_counts'], dict(typed_static=2, own_private_REF5=1))
        self.assertTrue(model['query_producer_Source_inverse']['whole_original_function_inverse'])
        self.assertFalse(model['class_nest_identity_from_new_MHRM_self_row'])
        for plan in plans:
            before = API.R.checked(plan['original_assembly']).read_text('utf8')
            self.assertEqual(API.restore(plan['text'], plan['Source_inverse']), before)
            self.assertTrue(plan['text'].endswith(before[before.index('\n.code\n'):]))
            self.assertTrue(plan['exact_complete_source_inverse'])

    def test_static_and_private_records_use_every_exact_validator_cursor(self):
        self.project()
        self.assertEqual(self.calls, [(5, 14, 24, 6), (6, 17, 24, 5), (7, 20, 25, 6)])

    def test_repeated_interfaces_are_not_deduplicated_across_Classes(self):
        plans, model = self.project(); text = plans[-1]['text']
        self.assertEqual(model['direct_interfaces'], [2, 2, 2])
        self.assertEqual([r['offset'] for r in model['direct_interface_rows']], [1, 2, 3])
        self.assertIn('boom_class_interfaces_ids LABEL DWORD\n DWORD 2,2,2,2\n', text)
        self.assertIn(' DWORD 4,16,3,0\n', text)
        self.assertNotIn(' DWORD 3,', text.split('boom_class_interfaces_ids LABEL DWORD\n')[1])

    def test_zero_count_interface_placeholder_is_replaced_without_losing_rows(self):
        role = 'class-interfaces-service'; text = API.R.checked(self.units[role]['assembly']).read_text('utf8')
        self.unit(role, text.replace(' DWORD 1,16,3,0', ' DWORD 0,16,3,0').replace(' LABEL DWORD\n DWORD 2\n', ' LABEL DWORD\n DWORD 0\n'))
        plans, model = self.project()
        self.assertEqual([r['offset'] for r in model['direct_interface_rows']], [0, 1, 2])
        self.assertIn('boom_class_interfaces_ids LABEL DWORD\n DWORD 2,2,2\n', plans[-1]['text'])

    def test_missing_or_wrong_normal_host_and_interface_proofs_reject(self):
        for key in ('host_type_id', 'interface_type_id', 'missing'):
            old = copy.deepcopy(self.proof)
            if key == 'missing': self.proof['per_record'].pop('6')
            else: self.proof['per_record']['6'][key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError): self.project()
            self.proof = old

    def test_wrong_authority_rejects_before_record_validation(self):
        self.authority = dict(other='authority')
        with self.assertRaises(ValueError): self.project()
        self.assertEqual(self.calls, [])

    def test_changed_Class_bytes_are_rejected(self):
        Path(self.ns['new_normal_additions'][0]['class_file']['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.project()

    def test_class_method_and_field_identity_gaps_reject(self):
        original = copy.deepcopy(self.ns)
        for key in ('type', 'method', 'field'):
            g = self.ns['new_normal_additions'][1]
            if key == 'type': g['type_id'] += 1
            elif key == 'method': g['methods'][1]['id'] += 1
            else: g['layout']['fields'][0]['id'] += 1
            with self.subTest(key=key), self.assertRaises(ValueError): self.project()
            self.ns = copy.deepcopy(original)

    def test_whole_original_and_private_contracts_cannot_be_edited(self):
        original = copy.deepcopy(self.ns)
        changes = [lambda p: p['host']['origin'].update(loader='app'),
                   lambda p: p.update(constant=999),
                   lambda p: p['implementation_member'].update(code_sha256='0' * 64),
                   lambda p: p['implementation'].update(reference_kind=7),
                   lambda p: p['private_access'].update(STRONG=False)]
        for change in changes:
            change(self.ns['new_normal_additions'][1]['contract'])
            with self.subTest(change=change), self.assertRaises(ValueError): self.project()
            self.ns = copy.deepcopy(original)

    def test_named_normal_and_hidden_history_cannot_be_dropped(self):
        original = copy.deepcopy(self.ns)
        for key in ('all_named_additions', 'all_slots', 'all_normal_additions'):
            self.ns[key] = self.ns[key][1:]
            with self.subTest(key=key), self.assertRaises(ValueError): self.project()
            self.ns = copy.deepcopy(original)

    def test_hidden_flag_and_direct_interface_mismatch_reject(self):
        original = copy.deepcopy(self.ns)
        self.ns['new_normal_additions'][1]['class_mirror']['flags'] = 1
        with self.assertRaises(ValueError): self.project()
        self.ns = original
        self.ns['new_normal_additions'][1]['contract']['interface']['name'] = 'p/Other'
        self.expected[1]['contract']['interface']['name'] = 'p/Other'
        with self.assertRaises(ValueError): self.project()

    def test_partial_original_directories_are_rejected(self):
        role = 'class-interfaces-service'; text = API.R.checked(self.units[role]['assembly']).read_text('utf8')
        self.unit(role, text.replace(' DWORD 1,16,3,0', ' DWORD 2,16,3,0'))
        with self.assertRaises(ValueError): self.project()

    def test_unsupported_raw_attributes_still_reject_in_original_producer(self):
        parser = API.M.C.I.Source
        def raw(blob):
            result = parser(blob); result.attrs.append(('NestHost', b'\0\1')); return result
        with patch.object(API.M.C.I, 'Source', side_effect=raw), self.assertRaises(ValueError): self.project()

    def test_inverse_tampering_and_missing_owner_reject(self):
        plans, _ = self.project(); plan = plans[0]
        with self.assertRaises(ValueError): API.restore(plan['text'].replace('old_lexical', 'changed', 1), plan['Source_inverse'])
        self.units.pop(API.ROLES[-1])
        with self.assertRaises(ValueError): self.project()

    def test_private_projection_does_not_modify_published_globals(self):
        before = dict(API.R.MODULES); edit = API.R.Edit; writer = API.Q.project_units
        self.project(); self.project()
        self.assertEqual(API.R.MODULES, before)
        self.assertIs(API.R.Edit, edit); self.assertIs(API.Q.project_units, writer)


if __name__ == '__main__': unittest.main()
