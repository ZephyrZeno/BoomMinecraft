"""Check iterator delegation, a stored outer receiver and inherited storage in the same method."""
from hashlib import sha256
from types import SimpleNamespace
import unittest

import original_package_field_calls as package
import original_reference_stack_linked as stack


class ReceiverFields(unittest.TestCase):
    def setUp(self):
        case = package.PackageFields()
        case.setUp()
        self.data = d = case.data
        field = dict(name='outer', descriptor='Lp/Sub;', access=0x12)
        d.raw[5].fields = [field]
        code = bytes.fromhex('2a b40001 b40002 b0')
        d.raw[5].code = lambda _: dict(bytes=code)
        self.members = {
            1: dict(owner='p/Reader', name='outer', descriptor='Lp/Sub;'),
            2: dict(owner='p/Sub', name='stored', descriptor='LObject;'),
        }
        d.raw[5].member = self.members.__getitem__
        d.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4, 7])
        d.layouts[5] = d.layout(5, 0)
        d.layouts[5]['candidate']['fields'][0]['member'] = dict(field, owner=5, index=0)
        d.maps.append(dict(id=21, declaring_class=5, declaring_field=0, reference=True, storage_bytes=8,
                           rows=[dict(receiver_class=5, offset=0)]))

    def plan(self, *, mixed=True):
        d = self.data
        return package.M.plan(d.method, d.sources, d.layouts, d.maps, include_caller=mixed)

    def test_chain_has_two_independent_receivers(self):
        own, inherited = self.plan()
        self.assertEqual((own['resolution'], own['map_id'], own['receiver_offset']), ([5], 21, 0))
        self.assertEqual(inherited['resolution'], [1, 2, 3])
        self.assertEqual((inherited['offset'], inherited['receiver_offset']), (0, 8))
        self.assertEqual((own['PC'], inherited['PC']), (1, 4))

    def test_default_mode_still_requires_external_receivers(self):
        with self.assertRaisesRegex(ValueError, 'external receiver'):
            self.plan(mixed=False)

    def test_private_field_on_ancestor_rejected(self):
        self.data.field['access'] = 2
        with self.assertRaisesRegex(ValueError, 'Inaccessible'):
            self.plan()

    def test_local_fields_alone_do_not_make_an_external_path(self):
        self.members[2] = self.members[1]
        with self.assertRaisesRegex(ValueError, 'external field'):
            self.plan()

    def test_missing_outer_map_rejected(self):
        self.data.maps.pop()
        with self.assertRaisesRegex(ValueError, 'field map'):
            self.plan()

    def test_wrong_offset_in_subclass_rejected(self):
        self.data.maps[0]['rows'][-1]['offset'] = 0
        with self.assertRaisesRegex(ValueError, 'receiver-specific'):
            self.plan()

    def test_unknown_receiver_loader_rejected(self):
        self.data.classes[1]['origin']['loader'] = 'other'
        self.assertRaises(ValueError, self.plan)

    def test_caller_storage_must_match_owner(self):
        self.data.layouts[5]['candidate']['fields'][0]['member']['name'] = 'wrong'
        self.assertRaises(ValueError, self.plan)


class IteratorTransfers(unittest.TestCase):
    def setUp(self):
        self.predicate = stack.source('2a b40007 b900080100 ac', [0, 1, 4, 9], '()Z', stack=1)
        self.test_call = stack.call(4, 185, 'hasNext', '()Z', 8)
        self.field = stack.field(1, 180)
        self.read = stack.source('2a 2a b40007 b900080100 b60009 b0', [0, 1, 2, 5, 10, 13],
                                 '()Ljava/lang/Object;', stack=2)
        self.next_call = stack.call(5, 185, 'next', '()Ljava/lang/Object;', 8)
        self.convert = dict(stack.call(10, 182, 'convert', '(Ljava/lang/Object;)Ljava/lang/Object;', 9),
                            kind='virtual-dispatch', label='boom_batch_call_20_9_182')

    def test_plan(self):
        rows = stack.M.plan(self.predicate, [self.test_call], [self.field], [])
        self.assertEqual([r['slot'] for r in rows], [1, 1, 1, 1])
        self.assertEqual((rows[-1]['opcode'], rows[-1]['pop']), (172, 1))

    def read_plan(self):
        return stack.M.plan(self.read, [self.next_call, self.convert], [stack.field(2, 180)], [])

    def test_wrapper_survives_read(self):
        rows = self.read_plan()
        self.assertEqual([r['slot'] for r in rows], [1, 2, 2, 2, 1, 1])
        self.assertEqual([r['pop'] for r in rows[3:]], [1, 2, 1])

    def test_wrong_dispatch_opcode(self):
        self.convert['label'] = 'boom_batch_call_20_9_185'
        self.assertRaises(ValueError, self.read_plan)

    def test_wrong_dispatch_kind(self):
        self.convert['kind'] = 'interface-dispatch'
        self.assertRaises(ValueError, self.read_plan)

    def test_wrong_member_kind(self):
        self.convert['member']['interface'] = True
        self.assertRaises(ValueError, self.read_plan)

    def test_extra_argument(self):
        self.convert['member']['descriptor'] = '(LA;LB;)LResult;'
        self.assertRaises(ValueError, self.read_plan)

    def test_reference_cannot_be_returned_as_boolean(self):
        self.test_call['member']['descriptor'] = '()LObject;'
        self.assertRaises(ValueError, stack.M.plan, self.predicate, [self.test_call], [self.field], [])

    def test_boolean_cannot_flow_into_object_argument(self):
        self.next_call['member']['descriptor'] = '()Z'
        self.assertRaises(ValueError, self.read_plan)

    def test_non_boolean_return_opcode(self):
        method = stack.source('2a b40007 b900080100 b0', [0, 1, 4, 9], '()Z', stack=1)
        self.assertRaises(ValueError, stack.M.plan, method, [self.test_call], [self.field], [])

    def test_static_identity_without_calls(self):
        method = stack.source('2a b0', [0, 1], '(Ljava/lang/Object;)Ljava/lang/Object;', stack=1)
        method['access'] = 8
        trace = 'c78424 e8000000 '
        body = bytearray.fromhex(trace + '00000000 488b8424 c0000000 48898424 c8000000 '
                                 + trace + '01000000 488b8424 c8000000 eb0c '
                                 '488b4c2430 e8 00000000 33c0 48898424 00010000')
        image = SimpleNamespace(at=lambda start, size: body[:size])
        symbols = dict(boom_m12_body=100, boom_exception_materialize=100+len(body)-10)
        material = dict(runtime_functions=[(100, 100+len(body), None)])
        assembly = ''.join(f'boom_m12_body_L{pc}:\n    mov DWORD PTR [rsp+232], {pc}\n' for pc in (0, 1))
        args = (image, symbols, material, method, assembly, [], [], [], [])
        self.assertEqual(stack.M.verify(*args)['calls'], 0)
        body[15] ^= 8
        self.assertRaises(ValueError, stack.M.verify, *args)


if __name__ == '__main__':
    unittest.main()
