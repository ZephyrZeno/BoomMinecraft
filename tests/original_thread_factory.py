"""Reference and boolean captures for a static java.util.concurrent.ThreadFactory."""
from copy import deepcopy
from struct import pack
from unittest.mock import patch
import unittest

import original_static_lambda as fixture
from linked_consumer_bridge import bridge


F = fixture.load('normal-lambda-static-cohort-source')
ASM = fixture.load('normal-lambda-static-cohort-assembly')
R = fixture.load('normal-lambda-static-cohort-runtime-source')
L, S = fixture.L, fixture.S
NAME = 'java/util/concurrent/ThreadFactory'
TASK = 'Ljava/lang/Runnable;'
THREAD = 'Ljava/lang/Thread;'
STRING = 'Ljava/lang/String;'
COUNTER = 'Ljava/util/concurrent/atomic/AtomicInteger;'
SIG = '(' + TASK + ')' + THREAD


def batch(captures=(STRING, COUNTER, 'Z')):
    data = fixture.batch()
    record = data[0][0]
    p = record['contract']
    prefix = '(' + ''.join(captures)
    target = prefix + SIG[1:]
    p.update(rule=F.E.RULE, sam_name='newThread', captures=list(captures),
             factory_descriptor=prefix + ')L' + NAME + ';', sam_descriptor=SIG,
             instantiated_descriptor=SIG, sam_arguments=[TASK], instantiated_arguments=[TASK],
             implementation_arguments=[*captures, TASK], sam_result=THREAD, instantiated_result=THREAD,
             implementation_result=THREAD, primitive_type_adaptation='exact_descriptor_identity_only',
             ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False))
    p['interface'].update(name=NAME, source_sha256='iface')
    p['implementation'].update(name='worker', descriptor=target, interface=False)
    p['implementation_member'].update(name='worker', descriptor=target, access=0x100a,
                                      code_sha256='method', class_sha256='host')
    record['layout'] = F.capture_layout(p)
    for i, field in enumerate(record['layout']['fields']):
        field['id'] = 10 + i
    n = len(captures)
    ctor, create, sam = record['methods']
    ctor.update(descriptor=prefix + ')V', code_length=5 + 6 * n)
    create.update(descriptor=p['factory_descriptor'], code_length=8 + 2 * n)
    sam.update(name='newThread', descriptor=SIG, code_length=6 + 4 * n)
    data[1]['per_record']['20'].update(type_ids={fixture.OBJ: 2, STRING: 5, COUNTER: 6, 'Z': 7, TASK: 8, THREAD: 9},
        SAM_original_declarations=[dict(UID=16, holder=3, name='newThread', descriptor=SIG,
                                        access=0x401, original_Class_SHA256='iface')])
    data[4]['selected_methods']['13'] = dict(class_id=4, name='worker', descriptor=target,
                                              code_sha256='method', source_sha256='host')
    return data


class ThreadFactoryTests(unittest.TestCase):
    def setUp(self):
        self.data = batch()
        self.rec = self.data[0][0]
        self.plan = self.rec['contract']
        self.old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        self.new = dict(type_capacity=21, method_capacity=43, field_capacity=13,
                        new_capture_fields=3, new_reference_fields=2, new_scalar_fields=1,
                        **{'old_' + k: v for k, v in self.old.items()})

    def test_generated_bytecode_and_capture_order(self):
        self.assertTrue(F.thread_factory(self.plan))
        raw = F.C.I.Source(F.generated_class(self.plan))
        self.assertEqual([f['descriptor'] for f in raw.fields], [STRING, COUNTER, 'Z'])
        bodies = [raw.code(m)['bytes'] for m in raw.methods]
        self.assertEqual([len(b) for b in bodies], [23, 14, 18])
        ctor, create, sam = [list(F.C.I.stream(b)) for b in bodies]
        self.assertEqual([o['pc'] for o in ctor if o['opcode'] == 181], [7, 13, 19])
        self.assertEqual([(o['opcode'], o['operand']['Local']) for o in create if o['opcode'] in (21, 25)],
                         [(25, 0), (25, 1), (21, 2)])
        self.assertEqual([o['pc'] for o in sam if o['opcode'] == 180], [1, 5, 9])
        self.assertEqual((sam[-2]['pc'], sam[-2]['opcode'], sam[-1]['opcode']), (14, 184, 176))
        self.assertEqual(raw.member(sam[-2]['operand']['Constant'])['descriptor'],
                         self.plan['implementation']['descriptor'])

    def test_boolean_assembly_route(self):
        self.assertTrue(ASM.BOOLEAN.domain(self.plan))
        with patch.object(ASM.F, 'verify_contract', return_value=True), \
                patch.object(ASM.BOOLEAN, 'body', return_value='boolean') as lower:
            self.assertEqual(ASM.body(self.rec, None), 'boolean')
            lower.assert_called_once_with(self.rec, None)

    def test_constructor_parameters_do_not_treat_boolean_as_a_reference(self):
        g = dict(self.rec, fields=self.rec['layout']['fields'])
        self.assertEqual(R.constructor_params(g, 1, [5, 6, 7]),
                         'provider_cinvoke_params1 LABEL BYTE\n DWORD 8,5\n QWORD OFFSET boom_t5\n'
                         ' DWORD 8,6\n QWORD OFFSET boom_t6\n DWORD 0,7\n QWORD 0\n')
        for change in (dict(reference=True), dict(storage_bytes=4), dict(descriptor='B')):
            other = deepcopy(g)
            other['fields'][2].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                R.constructor_params(other, 1, [5, 6, 7])

    def test_descriptor_mismatch_is_not_an_adapter(self):
        for key, value in [('sam_descriptor', '()V'), ('implementation_arguments', [COUNTER, STRING, 'Z', TASK]),
                           ('instantiated_result', fixture.OBJ), ('sam_name', 'get'),
                           ('primitive_type_adaptation', 'boxing'), ('captures', [STRING, COUNTER, 'I']),
                           ('ordinary_target', dict(CallerSensitive=True, signature_polymorphic=False))]:
            data = batch()
            plan = data[0][0]['contract']
            plan[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.assertFalse(F.thread_factory(plan))
                L.project(*data)

    def test_complete_field_range_and_constant_pool(self):
        self.assertEqual(S.check_tail([self.rec], self.old, self.new), [20])
        names = {self.plan['generated_name']: 20, 'java/lang/Object': 2, NAME: 3, 'example/Host': 4}
        self.assertEqual(S.check_bindings(self.rec, names, self.data[1]), names)
        with self.assertRaises(ValueError):
            S.check_bindings(self.rec, dict(names, Z=7), self.data[1])
        for key in ('new_scalar_fields', 'new_reference_fields', 'new_capture_fields', 'field_capacity'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.check_tail([self.rec], self.old, dict(self.new, **{key: self.new[key] + 1}))
        for change in (dict(id=11), dict(reference=True), dict(offset=8), dict(storage_bytes=4)):
            record = deepcopy(self.rec)
            record['layout']['fields'][-1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                S.check_tail([record], self.old, self.new)

    def test_selected_target_and_receiver(self):
        plan = L.project(*self.data)
        self.assertEqual(plan['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(plan['tables'][0]['appended'], [dict(receiver=20, target=42)])
        for key, wrong in [('source_sha256', 'changed'), ('code_sha256', 'new'), ('descriptor', SIG)]:
            data = batch()
            data[4]['selected_methods']['13'][key] = wrong
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)

    def test_reference_prefix_preserves_logical_capture_order(self):
        record = batch(('Z', STRING, 'Z', COUNTER))[0][0]
        layout = record['layout']
        self.assertEqual([f['offset'] for f in layout['fields']], [16, 0, 17, 8])
        self.assertEqual(layout['physical_field_order'], [1, 3, 0, 2])
        self.assertEqual(layout['payload_bytes'], 18)
        S.check_tail([record], self.old, dict(self.new, new_capture_fields=4, new_scalar_fields=2, field_capacity=14))
        self.assertTrue(F.thread_factory(batch(['Z'] * 15)[0][0]['contract']))
        self.assertFalse(F.thread_factory(batch(['Z'] * 16)[0][0]['contract']))

    def test_machine_moves_and_abi_widths(self):
        fields = self.rec['layout']['fields']
        self.assertEqual(bridge._capture_moves(fields[0]), (bytes.fromhex('498906'), bytes.fromhex('498b06')))
        self.assertEqual(bridge._capture_moves(fields[2]), (bytes.fromhex('83e00141884610'), bytes.fromhex('410fb64610')))
        self.assertEqual(bridge._write_arg(7), bytes.fromhex('4889442478'))
        self.assertEqual(bridge._write_arg(8), bytes.fromhex('4889842480000000'))
        with self.assertRaises(ValueError):
            bridge._capture_moves(dict(fields[2], storage_bytes=4))

    def test_machine_maps_bind_owner_and_physical_offsets(self):
        blocks = {400: pack('<IIQII', 0x4f424a43, 2, 17, 2, 3)}
        symbols = {'boom_layout20': 400}

        class Image:
            base = 0x140000000

            @staticmethod
            def at(where, length):
                return blocks[where][:length]

        for i, (width, ref, offset) in enumerate([(8, 1, 0), (8, 1, 8), (1, 0, 16)]):
            symbols['boom_batch_field_record' + str(10 + i)] = 500 + 32 * i
            blocks[500 + 32 * i] = pack('<6IQ', 0x464d4150, 1, 1, width, ref, 0, Image.base + 800 + 8 * i)
            blocks[800 + 8 * i] = pack('<II', 20, offset)
        self.assertEqual(len(bridge._capture_fields(Image, symbols, self.rec)), 3)
        for addr, idx in [(400, 16), (564, 12), (564, 16), (816, 0), (816, 4)]:
            changed = bytearray(blocks[addr])
            changed[idx] ^= 1
            with self.subTest(addr=addr, idx=idx), patch.dict(blocks, {addr: bytes(changed)}), self.assertRaises(ValueError):
                bridge._capture_fields(Image, symbols, self.rec)


if __name__ == '__main__':
    unittest.main()
