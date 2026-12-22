"""Flow and dispatch checks for replayed Java methods with exception handlers."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location('adapter_flow_test',
    Path(__file__).resolve().parents[1] / 'scripts/original-call-adapter-selection.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
F = A.FLOW


def method():
    # One invocation uses CP 7 twice, first after a failed resolution, then in a catch.
    code = bytes.fromhex('b80009 2ab900070100 b1 572ab900070100 b1 bf')
    pcs = [0, 10, 11, 12, 17]
    call = dict(kind='virtual_dispatch', caller_method=5, caller_class=4,
                label='boom_batch_call_4_7_185', opcode=185, constant=7, descriptor='()V',
                dispatch={'interface': True}, resolved_method=10, implemented=False)
    failure = dict(kind='missing_class_resolution', caller_method=5, caller_class=4,
                   label='boom_batch_missing_class_4_9_184', opcode=184, constant=9,
                   descriptor='()V', protocol='p/Missing', implemented=False)
    return dict(UID=5, Class=4, declared_slot=0, Class_SHA256='a' * 64,
                name='run', descriptor='()V', access=1, Code_hex=code.hex(),
                Code_SHA256=sha256(code).hexdigest(), emitted_PCs=pcs,
                reference_maps=[dict(pc=i) for i in pcs], bindings=[failure, call, call.copy()],
                original_handlers=[dict(start=0, end=3, target=10, catch_type='p/Error'),
                                   dict(start=3, end=10, target=18, catch_type=None)])


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.m = method()
        self.label = self.m['bindings'][1]['label']

    def test_call_only_in_exception_handler_and_dead_tail(self):
        rows, positions = A.requests([self.m], [self.label])
        self.assertEqual(rows[self.label]['callers'], {5})
        self.assertEqual([p['PC'] for p in positions], [12])
        self.assertEqual(list(F.reachable(self.m)[1]), [0])

    def test_new_with_a_missing_interface_preserves_its_exceptional_edge(self):
        body = bytearray.fromhex(self.m['Code_hex'])
        body[0] = 187
        self.m.update(Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest())
        binding = self.m['bindings'][0]
        binding.update(opcode=187, label='boom_batch_missing_class_4_9_187',
                       descriptor='p/Present', resolution_path=[11])
        ops, stops = F.reachable(self.m)
        self.assertEqual([op['pc'] for op in ops], [0, 10, 11, 12, 17])
        self.assertEqual(stops, {0: binding})
        for path in ([], [11, 11], [False], [-1], '11'):
            binding['resolution_path'] = path
            self.assertRaises(ValueError, F.reachable, self.m)
        del binding['resolution_path']
        self.assertRaises(ValueError, F.reachable, self.m)

    def test_resolution_path_does_not_override_a_member_reference(self):
        self.m['bindings'][0]['resolution_path'] = [17]
        self.assertRaises(ValueError, F.reachable, self.m)

    def test_member_resolution_keeps_the_signature_and_original_handler(self):
        record = self.m['bindings'][0]
        record.update(resolution_owner='p/Present', resolution_path=[17])
        ops, stops = F.reachable(self.m)
        self.assertEqual([op['pc'] for op in ops], [0, 10, 11, 12, 17])
        self.assertEqual(stops[0]['descriptor'], '()V')
        for owner in ('p/Missing', 'Lp/Present;', '[Lp/Present;', None):
            record['resolution_owner'] = owner
            self.assertRaises(ValueError, F.reachable, self.m)
        record['resolution_owner'] = 'p/Present'
        del record['resolution_path']
        self.assertRaises(ValueError, F.reachable, self.m)

    def test_handler_inside_handler(self):
        self.m['original_handlers'][1]['start'] = 10
        self.m['original_handlers'][1]['end'] = 18
        with self.assertRaises(ValueError):
            F.reachable(self.m)
        self.m['emitted_PCs'].append(18)
        self.m['reference_maps'].append(dict(pc=18))
        self.assertEqual(F.reachable(self.m)[0][-1]['pc'], 18)

    def test_forged_pcs_or_exception_targets_fail(self):
        for pcs in ([0], [0, 3, 10, 11, 12, 17], [0, 11, 10, 12, 17], [0, 10, 11, 12, 17, 17]):
            with self.subTest(pcs=pcs), self.assertRaises(ValueError):
                F.reachable(dict(self.m, emitted_PCs=pcs))
        for key, value in [('start', 1), ('end', 0), ('end', 20), ('target', 14)]:
            row = deepcopy(self.m)
            row['original_handlers'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.reachable(row)

    def test_incomplete_or_conflicting_binding_fails(self):
        for key, value in [('constant', 8), ('opcode', 192), ('implemented', True),
                           ('caller_method', 6), ('protocol', ''), ('label', 'renamed')]:
            row = deepcopy(self.m)
            row['bindings'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.reachable(row)
        self.m['bindings'][-1]['resolved_method'] += 1
        self.assertRaises(ValueError, A.requests, [self.m], [self.label])
        self.m['bindings'].pop()
        self.assertRaises(ValueError, A.requests, [self.m], [self.label])

    def test_control_flow_uses_branch_target_and_requires_frames(self):
        # The conditional branch can jump around the terminal instruction.
        code = bytes.fromhex('03990006 b80009 b1 bf')
        pcs = [0, 1, 4, 7, 8]
        row = dict(self.m, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                   emitted_PCs=pcs, reference_maps=[dict(pc=i) for i in pcs],
                   original_handlers=[dict(start=4, end=7, target=8, catch_type=None)])
        self.assertEqual([op['pc'] for op in F.reachable(row)[0]], pcs)
        self.assertRaises(ValueError, F.reachable, dict(row, reference_maps=row['reference_maps'][:-1]))
        code = code[:3] + b'\x05' + code[4:]
        self.assertRaises(ValueError, F.reachable,
                          dict(row, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest()))

    def test_verify_masm_handler_targets_and_tags(self):
        binding = self.m['bindings'][0]
        sites = [dict(UID=5, Class=4, PC=0, label=binding['label'], binding=binding,
                      negative_proof_qualified=False)]
        text = ''.join(f'boom_m5_body_L{i}:\n' for i in self.m['emitted_PCs'])
        text = text.replace('boom_m5_body_L0:\n', 'boom_m5_body_L0:\n    call ' + binding['label'] + '\n')
        text += ('    call boom_exception_match32\n    cmp DWORD PTR [rsp+96], 11\n'
                 '    je boom_m5_body_L10\nboom_m5_body_unhandled:\n')
        self.assertEqual(F.check_emission(self.m, sites, text)['handler_targets'], [10])
        self.assertRaises(ValueError, F.check_emission, self.m, [], text)
        self.assertRaises(ValueError, F.check_emission, self.m, sites, text.replace('    call ' + binding['label'], ''))
        for other in (text.replace('96], 11', '96], 12'), text + '    je boom_m5_body_L18\n',
                      text.replace('je boom_m5_body_L10', 'je boom_m5_body_L11')):
            self.assertRaises(ValueError, F.check_emission, self.m, sites, other)

    def test_branched_trace_caller_has_distinct_resolution_sites_without_handlers(self):
        # ifeq selects one of two getstatic instructions. Neither can fall through.
        code = bytes.fromhex('03990007 b20009 b1 b20008 b1')
        pcs = [0, 1, 4, 8]
        a = dict(self.m['bindings'][0], opcode=178, label='boom_batch_missing_class_4_9_178')
        b = dict(a, constant=8, label='boom_batch_missing_class_4_8_178')
        row = dict(self.m, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), bindings=[a, b],
                   emitted_PCs=pcs, reference_maps=[dict(pc=i) for i in pcs], original_handlers=[])
        self.assertEqual(F.reachable(row)[1], {4: a, 8: b})
        text = ''.join(f'boom_m5_body_L{pc}:\n' + (
            f"    call {binding['label']}\n" if binding else '') for pc, binding in zip(pcs, [None, None, a, b]))
        sites = [dict(UID=5, Class=4, PC=pc, label=item['label'], binding=item, negative_proof_qualified=False)
                 for pc, item in [(4, a), (8, b)]]
        self.assertEqual(F.check_emission(row, sites, text)['resolution_PCs'], [4, 8])
        self.assertRaises(ValueError, F.check_emission, row, sites, text + '    call boom_exception_match32\n')
        self.assertRaises(ValueError, F.check_emission, row, sites, text.replace(b['label'], a['label']))

    def test_class_loader_and_complete_table_must_match(self):
        table = ('.const\nALIGN 8\nboom_handlers5 DWORD 045584348h, 1, 2, 0\n'
                 '    QWORD OFFSET boom_handler_rows5, OFFSET boom_runtime_type_map, OFFSET boom_t1\n'
                 'boom_handler_rows5 LABEL BYTE\n    DWORD 0, 3, 10, 0\n    QWORD OFFSET boom_t2\n'
                 '    DWORD 3, 10, 18, 0\n    QWORD 0\n')
        owner = dict(method_ids=[5], name='p/C', origin=dict(loader='app'))
        raw = SimpleNamespace(name='p/C', methods=[self.m], code=lambda _: dict(
            bytes=bytes.fromhex(self.m['Code_hex']), handlers=self.m['original_handlers']))
        classes = {('bootstrap', 'java/lang/Throwable'): dict(id=1, origin=dict(source_id='jdk:java.base')),
                   ('app', 'p/Error'): dict(id=2)}
        sources = SimpleNamespace(raw=lambda _: raw, lookup=lambda l, n: classes.get((l, n)),
                                  types={2: dict(ancestors=[1])})
        text = table + '.code\n'
        self.assertEqual(F.handler_table(sources, owner, self.m, text), table)
        self.assertRaises(ValueError, F.handler_table, sources, owner, self.m, text.replace('18,', '17,'))
        sources.types[2]['ancestors'] = []
        self.assertRaises(ValueError, F.handler_table, sources, owner, self.m, text)

    def test_unresolved_call_stays_at_original_site(self):
        asm = f'boom_m5_body_L12:\n    call {self.label}\nboom_m5_body_L17:\n'
        result = F.unresolved_calls(self.m, asm, {self.label})
        self.assertEqual([(r['PC'], r['symbol']) for r in result], [(12, self.label)])
        self.assertRaises(ValueError, F.unresolved_calls, self.m, asm.replace('L12:', 'L10:'), {self.label})
        self.assertRaises(ValueError, F.unresolved_calls, self.m, asm, {'invented'})

    def test_selector_roots_do_not_claim_known_providers(self):
        unit = dict(complete_COFF_equal=True, imports=['boom_m9', 'boom_s4_1', 'boom_class5',
                    'boom_batch_literal_load_4_2', self.label, 'boom_trace_pool'])
        self.assertEqual(F.roots([unit], {'boom_trace_pool'}), dict(
            methods=[9], classes=[4, 5], calls=[self.label], literals=['boom_batch_literal_load_4_2']))
        self.assertRaises(ValueError, F.roots, [unit], set())
        unit['complete_COFF_equal'] = False
        self.assertRaises(ValueError, F.roots, [unit], set(unit['imports']))


class StaticForwarderTests(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a b80009 990006 1208 b0 01 b0 4c 01 b0')
        pcs = [0, 1, 4, 7, 9, 10, 11, 12, 13, 14]
        signature = '(Lp/Absent;)Ljava/lang/String;'
        self.label = 'boom_batch_literal_load_4_8'
        binding = dict(kind='string_literal_resolution', caller_class=4, caller_method=5, opcode=18,
                       constant=8, descriptor='Ljava/lang/String;', protocol='java/lang/String',
                       resolved_method=None, implemented=False, label=self.label)
        handlers = [dict(start=0, end=4, target=12, catch_type='java/lang/Exception')]
        self.method = dict(method(), name='wrap', access=9, descriptor=signature, bindings=[binding],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=pcs,
                           original_handlers=handlers, reference_maps=[dict(pc=i) for i in pcs],
                           deferred_types=[dict(initiating_loader='vanilla-application', descriptor='Lp/Absent;')])
        self.owner = dict(id=4, method_ids=[5, 6], name='p/Host', origin=dict(loader='vanilla-application'))
        member = dict(name='check', descriptor='(Lp/Absent;)Z')
        self.raw = SimpleNamespace(name='p/Host', methods=[dict(name='wrap', descriptor=signature, access=9),
                                                        dict(member, access=10)], cp={8: (8, 3)},
                                   code=lambda _: dict(bytes=code, handlers=handlers),
                                   member=lambda _: dict(member, owner='p/Host', interface=False))
        self.sources = SimpleNamespace(raw=lambda _: self.raw, lookup=lambda _, n: None if n == 'p/Absent'
                                       else self.owner)
        self.imports = {self.label, 'boom_m6'}
        ops = {1: '    call boom_m6\n', 4: '    je boom_m5_body_L10\n', 7: '    call ' + self.label + '\n'}
        self.text = ''.join(f'boom_m5_body_L{i}:\n' + ops.get(i, '') for i in pcs)
        self.text += ('    call boom_exception_match32\n    cmp DWORD PTR [rsp+96], 13\n'
                      '    je boom_m5_body_L12\nboom_m5_body_unhandled:\n')

    def check(self):
        return F.check_static_forwarder(self.sources, self.owner, self.method, self.text, self.imports)

    def test_complete_control_flow_does_not_create_a_missing_class_call(self):
        result = self.check()
        self.assertEqual(result['calls'], [dict(PC=1, target=6)])
        self.assertEqual(result['handler_targets'], [12])
        pending, = F.unresolved_calls(self.method, self.text, {self.label}, complete_reference=True)
        self.assertEqual((pending['PC'], pending['kind']), (7, 'string_literal_resolution'))
        self.assertRaises(ValueError, F.reachable, self.method)

    def test_branch_handler_and_call_targets_are_required(self):
        original = self.text
        for old, new in [('call boom_m6', 'call boom_m9'), ('je boom_m5_body_L10', 'jne boom_m5_body_L10'),
                         ('96], 13', '96], 14'), ('call ' + self.label, 'call boom_batch_literal_load_4_9')]:
            self.text = original.replace(old, new)
            self.assertRaises(ValueError, self.check)
        self.text = original
        self.method['emitted_PCs'].remove(12)
        self.assertRaises(ValueError, self.check)

    def test_static_method_and_unavailable_signature_must_match(self):
        self.raw.methods[1]['access'] = 2
        self.assertRaises(ValueError, self.check)
        self.raw.methods[1]['access'] = 10
        self.method['deferred_types'][0]['descriptor'] = 'Lp/Other;'
        self.assertRaises(ValueError, self.check)

    def test_own_class_check_precedes_static_code(self):
        self.imports.add('boom_class4')
        self.assertRaises(ValueError, self.check)
        self.text = '    lea rcx, boom_class4\n    call boom_class_ensure32\n' + self.text
        self.assertTrue(self.check()['complete_reference'])
        self.text = self.text.replace('rcx, boom_class4', 'rcx, boom_class5')
        self.assertRaises(ValueError, self.check)


class InstanceForwarderTests(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2a b40001 b900020100 a70003 2a b70003 b1')
        pcs = [0, 1, 4, 9, 12, 13, 16]
        self.label = 'boom_batch_call_4_2_185'
        binding = dict(kind='virtual_dispatch', caller_class=4, caller_method=5, opcode=185,
                       constant=2, descriptor='()V', resolved_method=7, implemented=False, label=self.label,
                       dispatch=dict(symbolic_owner=2, receiver_constraint=2, resolved_owner=1,
                                     resolved_index=0, interface=True))
        self.method = dict(method(), bindings=[binding], Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                           original_handlers=[], emitted_PCs=pcs, reference_maps=[dict(pc=i) for i in pcs],
                           deferred_types=[dict(initiating_loader='vanilla-application', descriptor='Lp/Absent;')])
        field = dict(name='service', descriptor='Lp/Child;', access=2)
        method_ref = dict(name='send', descriptor='()V')
        members = {1: dict(name='service', descriptor='Lp/Child;', owner='p/Host'),
                   2: dict(method_ref, owner='p/Child', interface=True),
                   3: dict(name='run', descriptor='()V', owner='p/Parent', interface=False)}
        base = SimpleNamespace(name='p/Base', access=33, parent='', methods=[dict(members[3], access=1)])
        parent = SimpleNamespace(name='p/Parent', access=33, parent='p/Base', methods=[])
        iface = SimpleNamespace(name='p/API', access=1537, interfaces=[], methods=[dict(method_ref, access=1025)])
        child = SimpleNamespace(name='p/Child', access=1537, interfaces=['p/API'], methods=[])
        host = SimpleNamespace(name='p/Host', access=33, parent='p/Parent', fields=[field],
                               methods=[dict(name='run', descriptor='(Lp/Absent;)V', access=1)],
                               code=lambda _: dict(bytes=code, handlers=[]), cp={1: (9, 1)},
                               member=lambda cp: members[cp])
        self.method['descriptor'] = host.methods[0]['descriptor']
        self.raw = [base, iface, child, parent, host]
        classes = [dict(id=i, name=row.name, origin=dict(loader='vanilla-application'),
                        fields=getattr(row, 'fields', []), method_ids=ids)
                   for i, (row, ids) in enumerate(zip(self.raw, [[6], [7], [], [], [5]]))]
        names = {cls['name']: cls for cls in classes}
        self.owner = classes[4]
        self.sources = SimpleNamespace(classes=classes, raw=lambda cls: self.raw[cls['id']],
                                       lookup=lambda _, name: names.get(name))
        self.imports = {self.label, 'boom_m6', 'boom_field_map0'}
        ops = {1: '    call boom_field_map0\n    mov rax, QWORD PTR [rax+0]\n', 4: '    call ' + self.label + '\n',
               9: '    jmp boom_m5_body_L12\n', 13: '    call boom_m6\n'}
        self.text = ''.join(f'boom_m5_body_L{i}:\n' + ops.get(i, '') for i in pcs)

    def check(self):
        return F.check_instance_forwarder(self.sources, self.owner, self.method, self.text, self.imports)

    def test_inherited_dispatch_and_superclass_call(self):
        self.assertEqual(self.check()['calls'], [dict(PC=13, target=6)])
        point, = F.unresolved_calls(self.method, self.text, {self.label}, complete_reference=True)
        self.assertEqual((point['PC'], point['symbol']), (4, self.label))
        self.method['bindings'][0]['dispatch']['resolved_owner'] = 2
        self.assertRaises(ValueError, self.check)

    def test_unrelated_interface_and_superclass_targets_rejected(self):
        self.raw[2].interfaces = []
        self.assertRaises(ValueError, self.check)
        self.raw[2].interfaces = ['p/API']
        self.raw[3].parent = 'p/Parent'
        self.assertRaises(ValueError, self.check)
        self.raw[3].parent = 'p/Base'
        self.raw[0].methods[0]['access'] = 2
        self.assertRaises(ValueError, self.check)

    def test_ambiguous_interface_method_and_wrong_argument_count(self):
        second = deepcopy(self.sources.classes[1])
        second.update(id=5, name='p/Second', method_ids=[8])
        self.sources.classes.append(second)
        self.raw.append(deepcopy(self.raw[1]))
        self.raw[5].name = second['name']
        lookup = self.sources.lookup
        self.sources.lookup = lambda loader, name: second if name == second['name'] else lookup(loader, name)
        self.raw[2].interfaces.append(second['name'])
        self.assertRaises(ValueError, self.check)
        self.raw[2].interfaces.pop()
        code = bytes.fromhex(self.method['Code_hex'].replace('b900020100', 'b900020200'))
        self.raw[4].code = lambda _: dict(bytes=code, handlers=[])
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.assertRaises(ValueError, self.check)

    def test_constructor_needs_matching_allocation_and_layout(self):
        code = bytes.fromhex('bb0004 59 b70005 4c 2a b40001 b900020100 b1')
        pcs = [0, 3, 4, 7, 8, 9, 12, 17]
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                           emitted_PCs=pcs, reference_maps=[dict(pc=i) for i in pcs])
        host = self.raw[4]
        host.code = lambda _: dict(bytes=code, handlers=[])
        host.cp[4] = (7, 6)
        host.class_name = lambda _: 'p/Base'
        constructor = dict(name='<init>', descriptor='()V', interface=False, owner='p/Base')
        self.raw[0].methods.append(dict(constructor, access=1))
        self.sources.classes[0]['method_ids'].append(8)
        member = host.member
        host.member = lambda cp: constructor if cp == 5 else member(cp)
        self.imports.update(('boom_class0', 'boom_layout0', 'boom_m8'))
        self.imports.remove('boom_m6')
        ops = {0: '    lea rcx, boom_class0\n    call boom_class_ensure32\n'
                  '    lea rdx, boom_layout0\n    call boom_object_new\n',
               4: '    call boom_m8\n', 9: '    call boom_field_map0\n    mov rax, QWORD PTR [rax+0]\n',
               12: '    call ' + self.label + '\n'}
        self.text = ''.join(f'boom_m5_body_L{i}:\n' + ops.get(i, '') for i in pcs)
        self.assertEqual(self.check()['calls'], [dict(PC=4, target=8)])
        original = self.text
        for old, new in [('boom_layout0', 'boom_layout3'), ('boom_object_new', 'boom_m8'),
                         ('boom_class_ensure32', 'boom_m6'), ('boom_m8', 'boom_m6')]:
            self.text = original.replace(old, new)
            self.assertRaises(ValueError, self.check)

    def test_field_branch_and_call_must_match(self):
        original = self.text
        for old, new in [('map0', 'map1'), ('rax+0', 'rax+8'), ('jmp boom_m5_body_L12', 'jmp boom_m5_body_L16'),
                         ('call boom_m6', 'call boom_m7'), ('call ' + self.label, 'call boom_batch_call_4_3_185')]:
            self.text = original.replace(old, new)
            self.assertRaises(ValueError, self.check)
        self.text = original
        self.imports.add('boom_layout2')
        self.assertRaises(ValueError, self.check)


class DeferredClassOperandTests(unittest.TestCase):
    def operand(self, opcode):
        row = method()
        body = bytes([1 if opcode != 189 else 3, opcode, 0, 9, 87, 177])
        binding = dict(row['bindings'][0], opcode=opcode, descriptor='p/Missing',
                       label=f'boom_batch_missing_class_4_9_{opcode}')
        pcs = [0, 1, 4, 5] if opcode in (192, 193) else [0, 1]
        row.update(Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest(), original_handlers=[],
                   bindings=[binding], emitted_PCs=pcs, reference_maps=[dict(pc=pc) for pc in pcs])
        sites = [dict(UID=5, Class=4, PC=1, label=binding['label'], binding=binding,
                      negative_proof_qualified=False)]
        text = 'boom_m5_body_L0:\nboom_m5_body_L1:\n'
        if opcode in (192, 193):
            text += '    cmp QWORD PTR [rsp+224],0\n    je boom_m5_body_P1_unresolved_null\n'
        text += f"    call {binding['label']}\n    jmp boom_m5_body_throw\n"
        if opcode in (192, 193):
            text += '    boom_m5_body_P1_unresolved_null:\n'
            if opcode == 193:
                text += '    mov QWORD PTR [rsp+224],0\n'
            text += 'boom_m5_body_L4:\nboom_m5_body_L5:\n'
        return row, sites, text

    def test_new_and_anewarray_stop_before_fallthrough(self):
        for opcode in (187, 189):
            row, sites, text = self.operand(opcode)
            self.assertEqual(F.check_emission(row, sites, text)['reachable_PCs'], [0, 1])
            self.assertRaises(ValueError, F.check_emission, row, sites, text + 'boom_m5_body_L4:\n')

    def test_nullable_casts_retain_normal_fallthrough(self):
        for opcode in (192, 193):
            row, sites, text = self.operand(opcode)
            self.assertEqual(F.check_emission(row, sites, text)['reachable_PCs'], [0, 1, 4, 5])
            row['emitted_PCs'] = [0, 1]
            self.assertRaises(ValueError, F.reachable, row)

    def test_cast_branch_target_and_stack_slot_must_match(self):
        row, sites, text = self.operand(193)
        for source, replacement in [('je ', 'jne '), ('_P1_', '_P4_'), ('mov QWORD PTR [rsp+224]', 'mov QWORD PTR [rsp+232]'),
                                    ('jmp boom_m5_body_throw', 'jmp boom_m5_body_L4')]:
            self.assertRaises(ValueError, F.check_emission, row, sites, text.replace(source, replacement))

    def test_allocation_cannot_bypass_resolution(self):
        row, sites, text = self.operand(187)
        self.assertRaises(ValueError, F.check_emission, row, sites, text + 'boom_m5_body_P1_unresolved_null:\n')

    def test_emitted_resolution_keeps_the_definition_path_at_the_right_pc(self):
        for opcode in (187, 189, 192, 193):
            row, sites, text = self.operand(opcode)
            row['bindings'][0].update(descriptor='p/Present', resolution_path=[17])
            self.assertRaises(ValueError, F.check_emission, row, sites, text)
            path = [dict(class_id=17, internal_name='p/Present', defining_loader='vanilla-application',
                         class_sha256='b' * 64)]
            sites[0]['definition_path'] = path
            self.assertEqual(F.check_emission(row, sites, text)['resolution_PCs'], [1])
            for k, v in [('class_id', 18), ('internal_name', 'p/Other'), ('defining_loader', 'custom'),
                         ('class_sha256', 'abc')]:
                changed = deepcopy(sites)
                changed[0]['definition_path'][0][k] = v
                self.assertRaises(ValueError, F.check_emission, row, changed, text)


if __name__ == '__main__':
    unittest.main()
