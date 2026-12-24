"""Keep both previously installed and newly assembled calls in the linked checks."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest

from original_entry_dispatch_batch import ClassFile


_spec = importlib.util.spec_from_file_location(
    'packed_dispatch', Path(__file__).resolve().parents[1] / 'scripts/original-packed-dispatch.py')
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)


class PackedDispatch(unittest.TestCase):
    def setUp(self):
        self.previous = dict(selected_dispatch_sites={}, selected_dispatch_tables={})
        self.additions = deepcopy(self.previous)
        self.new = 'boom_batch_call_4_9_182'
        self.old = 'boom_batch_call_4_7_185'
        bindings = []
        for label, op, cp, table, store in ((self.old, 185, 7, 21, self.previous),
                                            (self.new, 182, 9, 35, self.additions)):
            identity = dict(caller_class=4, opcode=op, constant=cp, descriptor='()V', resolved_method=40 + cp,
                            dispatch=dict(interface=op == 185, symbolic_owner=5, receiver_constraint=5))
            bindings.append(dict(identity, label=label, caller_method=10, kind='virtual_dispatch'))
            store['selected_dispatch_sites'][label] = dict(identity, label=label, table=table, diagnostic=None,
                                                          caller_methods=[10, 20], class_sha256='a' * 64)
            store['selected_dispatch_tables'][str(table)] = dict(
                id=table, resolved_method=40 + cp, interface=op == 185, diagnostic=None,
                rows=[dict(receiver=5, target=40 + cp, error=0)])
        # Each invoke has its receiver on the stack. The interface call repeats after the virtual call.
        code = bytes.fromhex('2a b900070100 2a b60009 2a b900070100 b1')
        self.methods = [dict(UID=10, Class=4, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                             Class_SHA256='a' * 64, emitted_PCs=[0, 1, 6, 7, 10, 11, 16],
                             bindings=[*bindings, deepcopy(bindings[0])])]
        self.selection = deepcopy({k: {**v, **self.additions[k]} for k, v in self.previous.items()})
        self.positions = [dict(caller=10, PC=7, end_PC=10, opcode=182, label=self.new)]

    def plan(self):
        return D.plan(self.methods, self.previous, self.selection, self.additions, self.positions)

    def test_repeated_reused_calls_survive(self):
        result = self.plan()
        self.assertEqual((result['new_calls'], result['reused_calls']), (1, 2))
        self.assertEqual([p['PC'] for p in result['positions']], [1, 7, 11])
        self.assertEqual(set(result['tables']), {'21', '35'})

    def test_all_entries_can_be_reused(self):
        self.previous = deepcopy(self.selection)
        self.additions = {}
        self.positions.clear()
        result = self.plan()
        self.assertEqual((result['new_calls'], result['reused_calls']), (0, 3))

    def test_new_adapter_position_disagrees(self):
        self.positions[0]['PC'] = 1
        self.assertRaisesRegex(ValueError, 'adapter position', self.plan)

    def test_missed_existing_binding(self):
        self.methods[0]['bindings'].pop()
        self.assertRaisesRegex(ValueError, 'matching binding', self.plan)

    def test_partial_code_is_not_full_coverage(self):
        self.methods[0]['emitted_PCs'].pop()
        self.assertRaisesRegex(ValueError, 'Complete method', self.plan)

    def test_changed_retained_receiver(self):
        self.selection['selected_dispatch_tables']['21']['rows'][0]['target'] = 123
        self.assertRaisesRegex(ValueError, 'table identity', self.plan)

    def test_old_entry_is_not_a_new_site(self):
        self.additions['selected_dispatch_sites'][self.old] = self.previous['selected_dispatch_sites'][self.old]
        self.assertRaisesRegex(ValueError, 'New adapter set', self.plan)

    def test_extra_table(self):
        self.additions['selected_dispatch_tables']['56'] = self.previous['selected_dispatch_tables']['21']
        self.assertRaisesRegex(ValueError, 'Unreferenced', self.plan)

    def test_wrong_class_in_both_selections(self):
        for data in (self.previous, self.selection):
            data['selected_dispatch_sites'][self.old]['class_sha256'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'Unqualified', self.plan)


class MixedResolution(unittest.TestCase):
    def setUp(self):
        self.host = ClassFile('Host', 0, [(10, 'copy', '(LData;)V', 9, '2a b60001 2a b60002 b1')])
        self.data = ClassFile('Data', 1, [(20, 'key', '()V', 17, 'b1'), (21, 'visit', '()V', 1, 'b1')])
        self.classes = [self.host.cls, self.data.cls]
        for cp, name in enumerate(('key', 'visit'), 1):
            self.host.refs[cp] = dict(owner='Data', name=name, descriptor='()V', interface=False)
        selected = {'20': self.data.selection(0)}
        source = D.CALLS.SOURCE
        start = source._method(self, self.host.cls, 0, selected)[0]
        self.request = source.discover_roots(self, dict(selected_methods=selected), [start])
        self.request['dispatch_rows_pruned'] = False
        label = 'boom_batch_call_0_2_182'
        digest = self.host.cls['origin']['sha256']
        binding = dict(label=label, caller_class=0, opcode=182, constant=2, resolved_method=21,
                       descriptor='()V', dispatch=dict(interface=False, symbolic_owner=1, receiver_constraint=1))
        code = self.host.bodies[0]
        self.method = dict(self.host.methods[0], UID=10, Class=0, Class_SHA256=digest, Code_hex=code.hex(),
                           Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4, 5, 8],
                           bindings=[dict(binding, caller_method=10, kind='virtual_dispatch')])
        site = dict(binding, class_sha256=digest, caller_methods=[10], diagnostic=None, table=3)
        table = dict(id=3, resolved_method=21, interface=False, diagnostic=None, rows=[])
        self.previous = dict(selected_methods=selected, selected_dispatch_sites={label: site},
                             selected_dispatch_tables={'3': table})
        self.added = dict(selected_methods={'10': self.host.selection(0)})
        self.current = deepcopy(self.previous)
        self.current['selected_methods'].update(self.added['selected_methods'])

    def raw(self, cls):
        return (self.host, self.data)[cls['id']]

    def lookup(self, loader, name):
        if loader == 'bootstrap':
            return next((row for row in self.classes if row['name'] == name), None)

    def expand(self):
        return D.expanded(self, self.request, [self.method], self.previous, self.current, self.added, [])

    def test_final_and_dynamic_with_same_opcode(self):
        plan = self.expand()
        self.assertEqual([(row['PC'], row['label']) for row in plan['steps']],
                         [(1, 'boom_m20'), (5, 'boom_batch_call_0_2_182')])
        self.assertEqual([p['PC'] for p in plan['dispatch']['positions']], [5])

    def test_direct_target_changed_after_projection(self):
        self.current['selected_methods']['20']['code_sha256'] = '0' * 64
        self.assertRaisesRegex(ValueError, 'Changed direct', self.expand)

    def test_method_can_now_be_overridden(self):
        self.data.methods[0]['access'] = 1
        self.assertRaises(ValueError, self.expand)


class DirectResolution(unittest.TestCase):
    def setUp(self):
        self.host = ClassFile('Host', 0, [(10, 'run', '()V', 9, 'b80001 b1')])
        self.target = ClassFile('Target', 1, [(20, 'go', '()V', 9, 'b1')])
        self.host.refs[1] = dict(owner='Target', name='go', descriptor='()V', interface=False)
        self.classes = [self.host.cls, self.target.cls]
        selected = {'20': self.target.selection(0)}
        source = D.CALLS.SOURCE
        root = source._method(self, self.host.cls, 0, selected)[0]
        self.request = source.discover_roots(self, dict(selected_methods=selected), [root])
        self.request['dispatch_rows_pruned'] = False
        self.previous = dict(selected_methods=selected, selected_dispatch_sites={}, selected_dispatch_tables={})
        self.added = dict(selected_methods={'10': self.host.selection(0)})
        self.current = deepcopy(self.previous)
        self.current['selected_methods'].update(self.added['selected_methods'])
        code = self.host.bodies[0]
        self.method = dict(self.host.methods[0], UID=10, Class=0, Class_SHA256=self.host.cls['origin']['sha256'],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 3],
                           bindings=[])
        self.symbols = dict(boom_m10_body=100, boom_m20=200)
        marker = bytes.fromhex('c7442420')
        body = marker + struct.pack('<IBi', 0, 0xe8, 87) + marker + struct.pack('<I', 3) + b'\xc3'
        self.image = SimpleNamespace(frames=[(100, 100 + len(body), 0)],
                                     virtual_section=lambda addr, size: dict(flags=0x60000020),
                                     at=lambda addr, size: body[addr-100:addr-100+size])
        self.moves = [(9, 4, 4, ('boom_m20',))]
        self.coff = SimpleNamespace(sections={1: dict(flags=0x60000020, size=len(body))},
                                    public=dict(boom_m10_body=('boom_m10_body', 0, 1)),
                                    relocations=lambda section: self.moves,
                                    bytes=lambda section, pos, size: b'\xe8' + bytes(4))

    def raw(self, cls):
        return (self.host, self.target)[cls['id']]

    def lookup(self, loader, name):
        if loader == 'bootstrap':
            return next((row for row in self.classes if row['name'] == name), None)

    def expand(self, positions=None):
        return D.expanded(self, self.request, [self.method], self.previous, self.current, self.added,
                          [] if positions is None else positions)

    def verify(self, batch, *, assembly=None):
        return D.verify_expanded(self.image, self.symbols, self.coff, [self.method], batch, assembly=assembly)

    def traced_method(self, prologue, after_call=b''):
        marker = bytes.fromhex('c7442420')
        body = (prologue + marker + struct.pack('<IBi', 0, 0xe8, 87 - len(prologue)) +
                after_call + marker + struct.pack('<I', 3) + b'\xc3')
        self.image.at = lambda addr, size: body[addr-100:addr-100+size]
        self.image.frames = [(100, 100 + len(body), 0)]
        self.moves[:] = [(9 + len(prologue), 4, 4, ('boom_m20',))]
        self.coff.sections[1]['size'] = len(body)
        return ''.join(f'boom_m10_body_L{pc}:\n    mov DWORD PTR [rsp+32], {pc}\n' for pc in (0, 3))

    def test_full_trace_disambiguates_frame_clear_and_branch_displacement(self):
        clear = bytes.fromhex('48 c7 84 24 e0 00 00 00 00 00 00 00')
        assembly = self.traced_method(clear, bytes.fromhex('75 48'))
        batch = self.expand()
        self.assertRaisesRegex(ValueError, 'ambiguous', self.verify, batch)
        result = self.verify(batch, assembly=assembly)
        self.assertEqual(result['direct'][0]['call_RVA'], 108 + len(clear))

    def test_full_trace_requires_the_emitted_slot_and_labels(self):
        assembly = self.traced_method(b'')
        for invalid in (assembly.replace('rsp+32', 'rsp+40'), assembly.replace('_L3:', '_L4:'), ''):
            with self.subTest(assembly=invalid):
                self.assertRaises(ValueError, self.verify, self.expand(), assembly=invalid)

    def test_full_trace_rejects_duplicate_marker_in_declared_slot(self):
        assembly = self.traced_method(bytes.fromhex('c7 44 24 20 00 00 00 00'))
        self.assertRaisesRegex(ValueError, 'Linked trace', self.verify, self.expand(), assembly=assembly)

    def test_full_trace_still_requires_the_correct_object_relocation(self):
        assembly = self.traced_method(b'')
        self.moves[0] = (9, 4, 4, ('boom_m21',))
        self.assertRaisesRegex(ValueError, 'relocation', self.verify, self.expand(), assembly=assembly)

    def test_resolved_static_call_without_dispatch(self):
        result = self.verify(self.expand())
        self.assertEqual([r['call_RVA'] for r in result['direct']], [108])
        self.assertEqual(result['checked_calls']['calls'], 0)
        self.assertEqual(result['summary'], dict(tables=0, sites=0, rows=0))
        self.assertFalse(result['execution_inferred'])

    def test_empty_invokes_are_not_a_direct_batch(self):
        batch = self.expand()
        batch['steps'].clear()
        self.assertRaisesRegex(ValueError, 'resolved direct', self.verify, batch)

    def test_new_position_without_dispatch(self):
        self.assertRaisesRegex(ValueError, 'Dispatch additions', self.expand, [dict(caller=10, PC=0)])

    def test_unrequested_table_change(self):
        self.current['selected_dispatch_tables']['9'] = {}
        self.assertRaisesRegex(ValueError, 'Dispatch additions', self.expand)

    def test_unused_dispatch_addition(self):
        self.added['selected_dispatch_sites'] = {'unexpected': {}}
        self.assertRaisesRegex(ValueError, 'Dispatch additions', self.expand)

    def test_changed_invoke_offset(self):
        batch = self.expand()
        batch['steps'][0]['end_PC'] = 4
        self.assertRaisesRegex(ValueError, 'Direct call trace', self.verify, batch)

    def test_duplicate_invoke(self):
        batch = self.expand()
        batch['steps'] *= 2
        self.assertRaisesRegex(ValueError, 'Direct call trace', self.verify, batch)

    def test_unseen_table_at_link_time(self):
        batch = self.expand()
        batch['dispatch']['tables']['1'] = {}
        self.assertRaisesRegex(ValueError, 'adapter metadata', self.verify, batch)

    def test_wrong_target_in_object(self):
        self.moves[0] = (9, 4, 4, ('boom_m21',))
        self.assertRaisesRegex(ValueError, 'method relocation', self.verify, self.expand())

    def test_wrong_target_in_program(self):
        self.symbols['boom_m20'] += 1
        self.assertRaisesRegex(ValueError, 'one linked call', self.verify, self.expand())

    def test_incomplete_original_code(self):
        self.method['emitted_PCs'].pop()
        self.assertRaisesRegex(ValueError, 'Incomplete method trace', self.expand)

    def test_legacy_dispatch_plan_still_requires_adapters(self):
        self.assertRaisesRegex(ValueError, 'No virtual', D.plan, [self.method], self.previous,
                               self.current, self.added, [])


class MixedObject(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_m1_body=108, boom_m2=144, boom_m3=300)
        self.calls = [dict(caller=1, label='boom_m2', call_RVA=110, kind='original-code'),
                      dict(caller=1, label='boom_m3', call_RVA=121, kind='selected')]
        self.sections = {1: dict(flags=0x60000020, size=60)}
        self.public = dict(boom_m1_body=('boom_m1_body', 8, 1), boom_m2=('boom_m2', 44, 1))
        self.moves = [(22, 4, 4, ('boom_m3',))]
        self.raw = {10: struct.pack('<Bi', 0xe8, 29), 21: struct.pack('<Bi', 0xe8, 0)}
        self.linked = {110: self.raw[10], 121: struct.pack('<Bi', 0xe8, 174)}
        self.coff = SimpleNamespace(sections=self.sections, public=self.public,
                                    bytes=lambda section, pos, size: self.raw[pos][:size],
                                    relocations=lambda section: self.moves)
        self.image = SimpleNamespace(at=lambda addr, size: self.linked[addr][:size])

    def check(self):
        return D._check_targets(self.image, self.symbols, self.coff, self.calls)

    def test_same_section_and_external(self):
        self.assertEqual(self.check(), [110])

    def test_local_displacement_mismatch(self):
        self.raw[10] = struct.pack('<Bi', 0xe8, 28)
        self.assertRaisesRegex(ValueError, 'local method', self.check)

    def test_local_symbol_in_another_section(self):
        self.public['boom_m2'] = ('boom_m2', 44, 2)
        self.assertRaisesRegex(ValueError, 'local method', self.check)

    def test_wrong_external_addend(self):
        self.raw[21] = struct.pack('<Bi', 0xe8, 1)
        self.assertRaisesRegex(ValueError, 'addend', self.check)

    def test_misdirected_linked_call(self):
        self.linked[121] = struct.pack('<Bi', 0xe8, 173)
        self.assertRaisesRegex(ValueError, 'resolved target', self.check)

    def test_repeated_relocation(self):
        self.moves *= 2
        self.assertRaisesRegex(ValueError, 'Invalid method relocation', self.check)

    def test_extra_unclaimed_target(self):
        self.moves.append((35, 4, 4, ('boom_m4',)))
        self.assertRaisesRegex(ValueError, 'Unclaimed', self.check)

    def test_reused_target_must_have_relocation(self):
        self.moves.clear()
        self.assertRaisesRegex(ValueError, 'local method', self.check)


if __name__ == '__main__':
    unittest.main()
