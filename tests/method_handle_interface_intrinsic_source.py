"""Assembly projections and generated Java 21 interface-entry contracts."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


def load(name):
    source = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'), source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


I = load('method-handle-interface-intrinsic-source')
L = load('derived-lambdaform-interface-source')
O, M = L.OBJECT, L.MEMBER


def entry(result=173):
    # Two incoming references, saved member in local 2, checked receiver in 3.
    code = [(42, 0), 184, (77, 2), (42, 0), 192, 89, (75, 0), (43, 1), 182,
            (78, 3), (45, 3), (44, 2), 192, 184, result]
    ops, pc = [], 0
    for inst in code:
        op, arg = (inst[0], {'Local': inst[1]}) if isinstance(inst, tuple) else (inst, None)
        after = pc + (3 if op in (182, 184, 192) else 1)
        ops.append(dict(opcode=op, operand=arg, wide_opcode=None, pc=pc, next=after))
        pc = after
    return ops


def binding():
    ids = dict(Object=1, MemberName=2, I=3, J=4, D=5)
    bspc = dict(type_capacity=64, source_epoch=22, namespace_token=33, canonical_type_ids=ids)
    args = [1, 4, 5, 2]
    raw = struct.pack('<8I2Q2IQ4I', 0x4e475342, 1, 64, 80, 4, 4, 6, 4, 22, 33, 64, 1, 0, *args)
    desc = f'({O}JD{M})J'
    model = dict(original_native_declaration=dict(UID=18, Code=None, access=0x188),
                 domain='intrinsic_signature_query', intrinsic_kind=4, name='linkToInterface',
                 descriptor=desc, opcode=184, handler=L.HANDLER, full_parameter_type_IDs=args,
                 canonical_parameter_type_IDs=args, full_return_type_ID=4, canonical_return_type_ID=4,
                 canonical_BSGN_hex=raw.hex(), canonical_BSGN_SHA256=hashlib.sha256(raw).hexdigest(),
                 signature_symbol='boom_derived_key', parameter_slots=6, source_epoch=22, namespace_token=33)
    linked = dict(verified=True, kind=4, handler=924, actual_declaration=18)
    return model, bspc, dict(target_descriptor=desc, argument_count=4), linked


class EntryTests(unittest.TestCase):
    def test_checked_receiver(self):
        shape = L.entry_shape(f'({O}{O})J', entry())
        self.assertEqual(shape['target_descriptor'], f'({O}{M})J')
        self.assertEqual((shape['check_PC'], shape['interface_PC'], shape['return_PC']), (12, 21, 24))

    def test_preserve_wide_argument_locals(self):
        code = entry()
        for index, op, slot in [(2, 58, 6), (9, 58, 7), (10, 25, 7), (11, 25, 6)]:
            code[index].update(opcode=op, operand=dict(Local=slot))
        code[11:11] = [dict(opcode=32, operand=dict(Local=2), wide_opcode=None),
                       dict(opcode=24, operand=dict(Local=4), wide_opcode=None)]
        for pc, op in enumerate(code):
            op.update(pc=pc, next=pc + 1)
        self.assertEqual(L.entry_shape(f'({O}{O}JD)J', code)['entry_slots'], 6)
        code[12]['operand']['Local'] = 3
        with self.assertRaises(ValueError):
            L.entry_shape(f'({O}{O}JD)J', code)

    def test_reject_bypassed_receiver_or_member(self):
        for index, wrong in [(8, 184), (10, 43), (11, 45), (12, 0), (13, 185), (14, 172)]:
            with self.subTest(index=index), self.assertRaises(ValueError):
                code = entry()
                code[index]['opcode'] = wrong
                L.entry_shape(f'({O}{O})J', code)

    def test_reject_pc_gap(self):
        code = entry()
        code[7]['pc'] += 1
        with self.assertRaises(ValueError):
            L.entry_shape(f'({O}{O})J', code)

    def test_key_distinguishes_java_slots_from_values(self):
        key = L.bind_key(*binding())
        self.assertEqual((key['parameter_slots'], key['raw_argument_count'], key['user_argument_count']),
                         (6, 4, 3))
        self.assertFalse(key['implicit_MethodHandle_receiver'])

    def test_bad_signature_key(self):
        for field, bad in [('opcode', 185), ('name', 'linkToVirtual'), ('intrinsic_kind', 1),
                           ('canonical_BSGN_SHA256', '0' * 64), ('parameter_slots', 4),
                           ('full_parameter_type_IDs', [1, 5, 4, 2]), ('canonical_return_type_ID', 3)]:
            model, *rest = binding()
            model[field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                L.bind_key(model, *rest)

    def test_missing_handler_and_foreign_epoch(self):
        for index, field in [(1, 'source_epoch'), (1, 'type_capacity'), (3, 'handler'),
                             (3, 'actual_declaration')]:
            inputs = binding()
            inputs[index][field] = 0
            with self.subTest(field=field), self.assertRaises(ValueError):
                L.bind_key(*inputs)


class AssemblyTests(unittest.TestCase):
    def test_both_directories_and_published_handler(self):
        text, audit = I.typed_assembly()
        self.assertIn('DWORD 05044494Dh,4,128,32', text)
        self.assertIn('OFFSET boom_mhn_virtual_dispatch_directory,OFFSET ' + I.DIRECTORY, text)
        self.assertIn('lea r9,[rsp+MID_INTERFACE_ROW]\n call ' + I.QUERY, text)
        self.assertEqual(text.count('PUBLIC ' + I.HANDLER + '\n'), 1)
        self.assertIn('cmp DWORD PTR [r10],04449484Dh', text)
        self.assertIn('cmp DWORD PTR [r10],04456484Dh', text)
        for edit in reversed(audit['edits']):
            at = edit['offset']
            text = text[:at] + edit['before'] + text[at + len(edit['after']):]
        self.assertEqual(text, I.V.render())

    def test_owner_guards(self):
        text = (' cmp ecx,3\n je mhi_pv_handler_next\n cmp ecx,6\n'
                ' cmp eax,3\n je mhi_record_kind\n cmp eax,6\n')
        obj, audit = I.owner_assembly(text)
        self.assertEqual(obj.count(',4\n'), 2)
        self.assertNotIn(',5\n', obj)
        self.assertTrue(audit['whole_previous_Source_inverse'])
        for bad in ('', text * 2, obj):
            with self.assertRaises(ValueError):
                I.owner_assembly(bad)

    def bindings(self):
        rows, lines = [], ['option casemap:none', 'boom_mhn_intrinsic_owner_pool DWORD 05049484Dh,2,192,8',
                           ' DWORD 4,5', ' QWORD 016h,021h', ' DWORD 1152,1084,6,32,192,0']
        for kind, name in enumerate(I.V.R.KINDS, 1):
            handler = 'boom_mhn_intrinsic_dispatch_virtual' if kind == 1 else I.V.R.HANDLERS.get(kind)
            rows.append(dict(name=name, kind=kind, original_declaration_uid=14 + kind, handler=handler))
            lines += [f' DWORD {kind},{14 + kind}', ' QWORD ' + ('OFFSET ' + handler if handler else '0')]
        model = dict(schema='MHIS128_intrinsic_resolver_v1', rows=rows, source_epoch=22,
                     namespace=33, holder=4, RMN=5)
        return model, '\n'.join(lines) + '\n'

    def test_two_bindings_share_declaration(self):
        model, owner = self.bindings()
        saved = copy.deepcopy(model)
        pools = I.bind_pools(model, owner)
        self.assertEqual(model, saved)
        for name in ('owner_pool', 'resolver'):
            source, audit = pools[name]
            self.assertEqual(source.count('OFFSET ' + I.HANDLER), 1)
            self.assertTrue(audit['whole_previous_Source_inverse'])
        self.assertIn(' DWORD 5,19\n QWORD 0\n', pools['owner_pool'][0])

    def test_foreign_owner(self):
        model, owner = self.bindings()
        for old, new in [('021h', '022h'), ('4,18', '4,19'), ('QWORD 0', 'QWORD 1')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                I.bind_pools(model, owner.replace(old, new))


if __name__ == '__main__':
    unittest.main()
