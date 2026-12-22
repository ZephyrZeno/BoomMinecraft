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


if __name__ == '__main__':
    unittest.main()
