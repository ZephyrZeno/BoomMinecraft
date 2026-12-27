"""Exercise source-PC and linked-adapter checks without a game installation."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'linked_dispatch', Path(__file__).resolve().parents[1] / 'scripts/original-dispatch-callers-linked.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class DispatchCallers(unittest.TestCase):
    def setUp(self):
        # Two uses of one interface constant and a different virtual call in between.
        code = bytes.fromhex('b900070100 b60002 b900070100 b1')
        digest = sha256(code).hexdigest()
        self.method = dict(Class=12, UID=31, Class_SHA256='a' * 64, Code_SHA256=digest,
                           Code_hex=code.hex(), emitted_PCs=[0, 5, 8, 13], bindings=[])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_sites={},
                              selected_methods={'31': dict(source_sha256='a' * 64, code_sha256=digest, class_id=12)})
        self.calls = []
        self.symbols = {'boom_m31_body': 4096}
        for pc, op, cp in [(0, 185, 7), (5, 182, 2), (8, 185, 7)]:
            label = f'boom_batch_call_12_{cp}_{op}'
            site = dict(label=label, opcode=op, constant=cp, caller_class=12, descriptor='()V',
                        resolved_method=100+cp, dispatch={'interface': op == 185})
            self.method['bindings'].append(dict(deepcopy(site), caller_method=31, kind='virtual_dispatch'))
            self.selection['selected_dispatch_sites'][label] = dict(
                site, diagnostic=None, caller_methods=[31], table=cp+5, class_sha256='a' * 64)
            self.calls.append(dict(caller=31, PC=pc, opcode=op, constant=cp,
                                   kind='interface-dispatch' if op == 185 else 'virtual-dispatch',
                                   member=dict(interface=op == 185, descriptor='()V')))
            self.symbols[label] = 8192 + 16*cp
        self.plan = self.qualify()
        self.body = bytearray()
        self.flags = 0x60000000
        for row in self.plan:
            self.body.extend(self.marker(row['PC']))
            self.emit(self.symbols[row['label']])
        self.body.extend(self.marker(13))

    def marker(self, pc):
        return b'\xc7\x84\x24' + struct.pack('<II', 280, pc)

    def emit(self, target):
        self.body.extend(b'\xe8' + struct.pack('<i', target - 4096 - len(self.body) - 5))

    def virtual_section(self, start, length):
        return {'flags': self.flags}

    def at(self, start, length):
        self.assertEqual((start, length), (4096, len(self.body)))
        return bytes(self.body)

    def qualify(self):
        return D.qualify([self.method], self.selection, self.calls)

    def verify(self):
        owner = dict(runtime_functions=[(4096, 4096 + len(self.body), 0)])
        return D.verify(self, self.symbols, owner, self.plan)

    def generated_call(self):
        first = self.plan[0]
        self.plan = [dict(first, generated=True, incoming=True, outgoing=False)]
        self.body = bytearray(self.marker(first['PC']))
        self.body.extend(bytes.fromhex('c7 43 04') + struct.pack('<I', first['PC']))
        self.body.extend(bytes.fromhex('c7 43 08') + struct.pack('<I', first['caller']))
        self.body.extend(bytes.fromhex('48 8b cb 48 8d 54 24 40'))
        self.emit(self.symbols[first['label']])
        self.body.extend(self.marker(first['end_PC']))

    def test_generated_reference_uses_its_own_context(self):
        self.generated_call()
        call, = self.verify()
        self.assertEqual(call['call_RVA'], 4096 + 33)
        self.assertEqual(call['adapter_RVA'], self.symbols[self.plan[0]['label']])

    def test_generated_context_and_arguments_must_precede_call(self):
        for offset in (14, 21, 27, 32):
            with self.subTest(offset=offset):
                self.generated_call()
                self.body[offset] ^= 1
                with self.assertRaisesRegex(ValueError, 'generated dispatch'):
                    self.verify()

    def test_generated_reference_cannot_be_an_emitted_original(self):
        self.generated_call()
        self.plan[0].update(outgoing=True)
        with self.assertRaisesRegex(ValueError, 'generated dispatch'):
            self.verify()

    def inherited_case(self):
        member = dict(owner='Child', name='value', descriptor='()V', interface=False)
        self.calls[1].update(kind='inherited-or-special-resolution', member=member.copy())
        self.site = self.selection['selected_dispatch_sites']['boom_batch_call_12_2_182']
        dispatch = dict(symbolic_owner=12, resolved_owner=10, resolved_index=0, interface=False)
        self.site['dispatch'] = dispatch
        self.method['bindings'][1]['dispatch'] = dispatch
        classes = {}
        for cid, name, parent, digest in [(12, 'Child', 'Middle', 'a'), (11, 'Middle', 'Base', 'b'),
                                          (10, 'Base', None, 'c')]:
            raw = SimpleNamespace(name=name, parent=parent, methods=[], member=lambda cp: member,
                                  code=lambda m: {'bytes': b'\xb1'})
            classes[cid] = dict(id=cid, name=name, origin=dict(loader='test', sha256=digest * 64),
                                access=1, method_ids=[], raw=raw)
        classes[10]['method_ids'].append(102)
        classes[10]['raw'].methods.append(dict(name='value', descriptor='()V', access=4))
        self.selection['selected_methods']['102'] = dict(class_id=10, name='value', descriptor='()V',
                                                         code_sha256=sha256(b'\xb1').hexdigest(),
                                                         source_sha256='c' * 64)
        self.sources = SimpleNamespace(classes=classes, raw=lambda cls: cls['raw'],
            lookup=lambda loader, name: next((v for v in classes.values() if v['name'] == name), None))

    def inherited_plan(self, retained=None):
        return D.qualify([self.method], self.selection, self.calls, sources=self.sources,
                         retained_dispatch=retained)

    def test_inherited_call_checks_original_declaration(self):
        self.inherited_case()
        self.plan = self.inherited_plan()
        inherited = self.verify()[1]['inherited']
        self.assertEqual((inherited['owner'], inherited['method'], inherited['selected']), (10, 102, True))
        self.selection['selected_methods']['102']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.inherited_plan)

    def test_changed_symbolic_owner_or_resolved_slot(self):
        for key in ('symbolic_owner', 'resolved_owner', 'resolved_index'):
            with self.subTest(key=key):
                self.inherited_case()
                self.site['dispatch'][key] += 1
                self.assertRaises(ValueError, self.inherited_plan)

    def test_nearer_declaration_cannot_be_skipped(self):
        self.inherited_case()
        middle = self.sources.classes[11]
        middle['method_ids'].append(77)
        middle['raw'].methods.append(dict(name='value', descriptor='()V', access=1))
        self.assertRaises(ValueError, self.inherited_plan)

    def test_reject_missing_or_cyclic_original_hierarchy(self):
        self.inherited_case()
        self.assertRaises(ValueError, self.qualify)
        self.sources.classes[11]['raw'].parent = 'Child'
        self.assertRaises(ValueError, self.inherited_plan)

    def test_inherited_member_must_match_constant_pool(self):
        self.inherited_case()
        self.calls[1]['member']['name'] = 'different'
        self.assertRaises(ValueError, self.inherited_plan)

    def test_unselected_target_requires_its_own_retained_table(self):
        self.inherited_case()
        del self.selection['selected_methods']['102']
        table = dict(rows=[dict(receiver=12, target=102)])
        self.selection['selected_dispatch_tables'] = {'7': table}
        retained = dict(verified=True, receiver_pruning=False, retained_unselected_target_UIDs=[102],
                        retained_tables=[dict(table_id=7, original_table=deepcopy(table))])
        self.assertRaises(ValueError, self.inherited_plan)
        self.assertFalse(self.inherited_plan(retained)[1]['inherited']['selected'])
        self.assertRaises(ValueError, self.inherited_plan, dict(retained, receiver_pruning=True))
        retained['retained_tables'][0]['table_id'] = 8
        self.assertRaises(ValueError, self.inherited_plan, retained)
        retained['retained_tables'][0]['table_id'] = 7
        table['rows'][0]['target'] = 999
        self.assertRaises(ValueError, self.inherited_plan, retained)

    def default_case(self):
        self.inherited_case()
        self.site['dispatch']['receiver_constraint'] = 12
        middle = self.sources.classes[11]['raw']
        middle.parent = None
        middle.interfaces = ['Base']
        base = self.sources.classes[10]
        base['access'] = base['raw'].access = 0x601
        base['raw'].interfaces = []
        base['raw'].methods[0]['access'] = 1
        return base

    def test_class_methodref_with_default_from_superclass_interface(self):
        self.default_case()
        self.plan = self.inherited_plan()
        row = self.verify()[1]
        self.assertEqual(row['label'], 'boom_batch_call_12_2_182')
        self.assertEqual((row['inherited']['owner'], row['inherited']['method']), (10, 102))

    def abstract_case(self):
        raw = self.default_case()['raw']
        raw.methods[0]['access'] = 0x401
        raw.code = lambda method: None
        self.selection['selected_methods'].pop('102')
        table = dict(id=7, resolved_method=102, interface=False, array_target=None, diagnostic=None,
                     rows=[dict(receiver=16, target=105, error=0), dict(receiver=17, target=None, error=14)])
        self.selection['selected_dispatch_tables'] = {'7': table}
        return table

    def test_abstract_call_keeps_class_site_and_has_no_direct_code(self):
        self.abstract_case()
        self.plan = self.inherited_plan()
        row = self.verify()[1]
        self.assertEqual(row['label'], 'boom_batch_call_12_2_182')
        self.assertEqual(row['inherited'], dict(owner=10, method=102, Code_SHA256=None,
                                                selected=False, abstract=True))

    def abstract_superclass_case(self):
        table = self.abstract_case()
        self.sources.classes[11]['raw'].parent = 'Base'
        self.sources.classes[11]['raw'].interfaces = []
        base = self.sources.classes[10]
        base['access'] = base['raw'].access = 0x421
        return table

    def test_abstract_superclass_keeps_virtual_dispatch(self):
        self.abstract_superclass_case()
        self.plan = self.inherited_plan()
        self.assertEqual(self.verify()[1]['inherited'], dict(owner=10, method=102, Code_SHA256=None,
                                                             selected=False, abstract=True))
        self.site['dispatch']['receiver_constraint'] = 10
        self.assertRaises(ValueError, self.inherited_plan)

    def test_package_abstract_superclass_has_no_direct_entry(self):
        self.abstract_superclass_case()
        self.sources.classes[10]['raw'].methods[0]['access'] = 0x400
        self.plan = self.inherited_plan()
        self.assertEqual(self.verify()[1]['inherited'], dict(owner=10, method=102, Code_SHA256=None,
                                                             selected=False, abstract=True))

    def test_package_abstract_method_checks_intermediate_package_and_loader(self):
        self.abstract_superclass_case()
        self.sources.classes[10]['raw'].methods[0]['access'] = 0x400
        middle = self.sources.classes[11]
        middle['origin']['loader'] = 'other'
        self.assertRaisesRegex(ValueError, 'caller package', self.inherited_plan)
        middle['origin']['loader'] = 'test'
        middle['name'] = middle['raw'].name = self.sources.classes[12]['raw'].parent = 'foreign/Middle'
        self.assertRaisesRegex(ValueError, 'caller package', self.inherited_plan)

    def test_package_abstract_interface_method_rejected(self):
        self.abstract_case()
        self.sources.classes[10]['raw'].methods[0]['access'] = 0x400
        self.assertRaises(ValueError, self.inherited_plan)

    def test_abstract_superclass_cannot_be_a_concrete_target(self):
        table = self.abstract_superclass_case()
        table['rows'][0]['target'] = 102
        self.assertRaises(ValueError, self.inherited_plan)
        self.abstract_superclass_case()
        self.sources.classes[10]['raw'].code = lambda method: {'bytes': b'\xb1'}
        self.assertRaises(ValueError, self.inherited_plan)

    def test_abstract_superclass_requires_original_abstract_flags(self):
        for flags in (0x411, 0x501, 0x421, 0x401 | 8):
            with self.subTest(flags=flags):
                self.abstract_superclass_case()
                self.sources.classes[10]['raw'].methods[0]['access'] = flags
                self.assertRaises(ValueError, self.inherited_plan)
        self.abstract_superclass_case()
        self.sources.classes[10]['raw'].access = 0x21
        self.assertRaises(ValueError, self.inherited_plan)

    def test_abstract_call_rejects_mismatched_or_missing_table(self):
        for field, value in [('resolved_method', 107), ('id', 71), ('array_target', 102), ('interface', True)]:
            with self.subTest(field=field):
                self.abstract_case()[field] = value
                self.assertRaises(ValueError, self.inherited_plan)
        self.selection['selected_dispatch_tables'].clear()
        self.assertRaises(ValueError, self.inherited_plan)

    def test_abstract_call_rejects_direct_alias_and_invalid_rows(self):
        self.abstract_case()
        self.selection['selected_methods']['102'] = {}
        self.assertRaises(ValueError, self.inherited_plan)
        for field, value in [('target', 102), ('receiver', 17), ('target', None)]:
            with self.subTest(field=field):
                self.abstract_case()['rows'][0][field] = value
                self.assertRaises(ValueError, self.inherited_plan)

    def test_default_cannot_change_symbolic_receiver(self):
        self.default_case()
        for cid in (10, 11):
            with self.subTest(receiver=cid):
                self.site['dispatch']['receiver_constraint'] = cid
                self.assertRaises(ValueError, self.inherited_plan)

    def test_default_rejects_nonconcrete_or_nonpublic_interface_member(self):
        for flags in (0, 2, 9, 0x401, 0x101):
            with self.subTest(flags=flags):
                self.default_case()['raw'].methods[0]['access'] = flags
                self.assertRaises(ValueError, self.inherited_plan)

    def test_default_rechecks_original_class_and_method_bytes(self):
        for key in ('code_sha256', 'source_sha256'):
            with self.subTest(key=key):
                self.default_case()
                self.selection['selected_methods']['102'][key] = '0' * 64
                self.assertRaises(ValueError, self.inherited_plan)

    def test_default_rejects_conflict_and_abstract_redeclaration(self):
        other = deepcopy(self.default_case())
        self.sources.classes[13] = other
        other.update(id=13, name='Other', method_ids=[115])
        other['raw'].name = 'Other'
        self.sources.classes[12]['raw'].interfaces = ['Other']
        self.assertRaises(ValueError, self.inherited_plan)
        other['raw'].interfaces = ['Base']
        other['raw'].methods[0]['access'] = 0x401
        self.assertRaises(ValueError, self.inherited_plan)

    def test_class_declaration_precedes_default(self):
        self.default_case()
        middle = self.sources.classes[11]
        middle['raw'].methods.append(dict(name='value', descriptor='()V', access=1))
        middle['method_ids'].append(129)
        self.assertRaises(ValueError, self.inherited_plan)

    def test_index_once_per_caller(self):
        owner = dict(runtime_functions=[(4096, 4096 + len(self.body), 0)])
        with patch.object(D, '_markers', wraps=D._markers) as scan:
            calls = D.verify(self, self.symbols, owner, iter(self.plan))
        self.assertEqual([row['PC'] for row in calls], [0, 5, 8])
        scan.assert_called_once_with(bytes(self.body), {0, 5, 8, 13})

    def test_shared_boundary_still_requires_one_marker(self):
        self.body += b'\xc7\x44\x24\x38' + struct.pack('<I', 5)
        self.assertRaisesRegex(ValueError, 'ambiguous', self.verify)

    def test_marker_index_excludes_unrequested_and_truncated_stores(self):
        short = b'\xc7\x44\x24\x38' + struct.pack('<I', 5)
        prefix = self.marker(8) * 2
        body = prefix + short + self.marker(5)[:-1]
        self.assertEqual(D._markers(body, {5}), {5: (len(prefix), len(prefix) + len(short), 56)})
        for bad in (8, 9, -1, 1 << 32):
            with self.subTest(pc=bad):
                self.assertRaises(ValueError, D._markers, body, {5, bad})

    def test_repeated_constant_distinct_calls(self):
        rows = self.verify()
        self.assertEqual([r['PC'] for r in rows], [0, 5, 8])
        self.assertEqual(rows[0]['adapter_RVA'], rows[2]['adapter_RVA'])
        self.assertNotEqual(rows[0]['call_RVA'], rows[2]['call_RVA'])

    def test_unknown_or_duplicate_position(self):
        for value in (5, 11):
            self.calls[0]['PC'] = value
            self.assertRaises(ValueError, self.qualify)

    def test_no_lost_or_duplicate_binding(self):
        edge = self.calls.pop()
        self.assertRaises(ValueError, self.qualify)
        self.calls.append(edge)
        self.method['bindings'].append(self.method['bindings'][0])
        self.assertRaises(ValueError, self.qualify)

    def test_wrong_member_or_constant_pool(self):
        for obj, name, value in [(self.calls[0], 'constant', 2), (self.calls[0]['member'], 'interface', False),
                                 (self.method['bindings'][1], 'caller_method', 99),
                                 (self.method, 'Code_hex', '00'), (self.selection, 'dispatch_rows_pruned', True)]:
            old = obj[name]
            obj[name] = value
            self.assertRaises(ValueError, self.qualify)
            obj[name] = old

    def test_call_elsewhere_cannot_satisfy_the_current_pc(self):
        self.body[12] ^= 1
        self.assertRaises(ValueError, self.verify)

    def test_readonly_code_and_trace_interval(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)
        self.flags = 0x60000000
        self.body[19] ^= 8
        self.assertRaises(ValueError, self.verify)

    def test_ambiguous_or_missing_frame(self):
        self.body.extend(self.marker(5))
        self.assertRaises(ValueError, self.verify)
        self.assertRaises(ValueError, D.verify, self, self.symbols, {'runtime_functions': []}, self.plan)


if __name__ == '__main__':
    unittest.main()
