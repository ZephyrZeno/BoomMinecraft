"""Interface handle records from the isolated reservation through linked Win64 code."""
import copy
import struct
import unittest
from unittest.mock import patch

import lookup_field_flow_source as field
from method_handle_interface_intrinsic_source import load, entry, binding, L, O

TABLES = field.T
METADATA = load('lookup-special-double-metadata')
RUNTIME = load('derived-class-runtime-source')
REVIEW = load('lookup-typed-call-review')
PLAN = load('lookup-field-flow-link-plan')
LINKED = load('lookup-field-flow-linked')


class InterfaceTables(unittest.TestCase):
    def setUp(self):
        prior = field.FieldTables()
        prior.setUp()
        self.old, self.bank, self.ns = prior.old, prior.bank, prior.ns
        self.prep = dict(prior.prep, current_PE='image')
        self.capacity = dict(verified=True, actual_build='parent', actual_PE='image', namespace='old',
                             installed_templates=1, template_limit=2, installed_slots=1, slot_limit=2)
        self.ns.update(old_namespace='old', definition_profile=L.PROFILE)
        del self.ns['source_families']
        slot, = self.ns['slots']
        for item in (self.ns['templates'][1], slot):
            item['interface_entry_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = L.PROFILE
        slot['methods'][0].update(name='invokeInterface', descriptor=f'({O}{O})J', access=8, code_sha256='code')
        slot['methods'][1].update(descriptor='()V', access=8, code_sha256='init')
        slot['runtime_class_name'] = 'java.lang.invoke.LambdaForm$DMH/0x0000000000000006'
        self.slot = slot

    def project(self):
        return TABLES.R.group_view(self.ns, self.prep, 'prep', family='interface', capacity=self.capacity)

    def test_projection_preserves_reservation(self):
        previous = copy.deepcopy(self.ns)
        view = self.project()
        self.assertEqual(self.ns, previous)
        self.assertEqual(view['native_capacity_binding'], self.capacity)
        self.assertEqual(METADATA.interface_partition(view)[0]['slots'], [self.slot])

    def test_stale_pe_or_exhausted_capacity(self):
        initial = self.capacity.copy()
        for key, value in [('actual_PE', 'foreign'), ('actual_build', 'different'), ('namespace', 'other'),
                           ('installed_templates', 0), ('template_limit', 1), ('slot_limit', 1)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.capacity = dict(initial, **{key: value})
                self.project()

    def test_missing_receiver_or_wrong_entry(self):
        for descriptor in (f'({O})J', f'({O}I)J', f'({O}{O})[I'):
            with self.subTest(descriptor=descriptor), self.assertRaises(ValueError):
                self.slot['methods'][0]['descriptor'] = descriptor
                METADATA.interface_partition(self.project())

    def test_append_preserves_old_slot_and_excludes_named_types(self):
        names = ['old', 'java/lang/invoke/LambdaForm$DMH']
        model, slots = TABLES.append_interface(self.bank, self.old, self.ns, names)
        self.assertEqual(model['template_internal_names'], names)
        self.assertEqual([s['type_id'] for s in slots], [4, 6])
        self.assertEqual(slots[1]['first_method_uid'], 20)
        self.assertEqual(slots[1]['static_root_symbol'], 'boom_s6_0')
        self.old['all_named_additions'][0]['type_id'] = 6
        with self.assertRaises(ValueError):
            TABLES.append_interface(self.bank, self.old, self.ns, names)

    def test_reject_wrong_definition_or_method(self):
        self.slot['interface_entry_source'] = 'foreign'
        with self.assertRaises(ValueError):
            self.project()
        self.slot['interface_entry_source'] = 'proof'
        self.slot['methods'][0]['name'] = 'invokeSpecial'
        with self.assertRaises(ValueError):
            TABLES.append_interface(self.bank, self.old, self.ns, ['old', 'java/lang/invoke/LambdaForm$DMH'])

    def test_runtime_pair_binds_initializer_and_receiver(self):
        proof = dict(verified=True, class_file=self.slot['class_file'], signature_kind=4,
                     raw_class_name='java/lang/invoke/LambdaForm$DMH', profile=L.PROFILE,
                     entry_Code_SHA256='code', initializer_Code_SHA256='init',
                     original_entry_program=entry(), shape=L.entry_shape(f'({O}{O})J', entry()))
        with patch.object(RUNTIME, 'checked', return_value='file'), patch.object(RUNTIME, 'read', return_value=proof):
            RUNTIME._interface_pair(self.slot)
            for key, value in [('signature_kind', 3), ('entry_Code_SHA256', 'other'),
                               ('initializer_Code_SHA256', 'other'), ('raw_class_name', 'foreign')]:
                with self.subTest(key=key), patch.dict(proof, {key: value}), self.assertRaises(ValueError):
                    RUNTIME._interface_pair(self.slot)
            self.slot['methods'][0]['descriptor'] = f'({O}{O})I'
            with self.assertRaises(ValueError):
                RUNTIME._interface_pair(self.slot)

class InterfaceCalls(unittest.TestCase):
    def setUp(self):
        model, self.pool, shape, self.linked = binding()
        model['original_native_declaration']['UID'] = self.linked['actual_declaration'] = 46750
        model.update(constant=27, caller=dict(id=7, method_ids=[31, 32], origin=dict(sha256='raw')))
        key = L.bind_key(model, self.pool, shape, self.linked)
        site = dict(constant=27, caller_type_id=7, signature_kind=4, source_opcode=184,
                    label='boom_derived_interface_7_27', original_declaration_uid=46750,
                    invocation_descriptor=shape['target_descriptor'], key_model=key,
                    occurrences=[dict(method_ordinal=0, PC=26, opcode=184)],
                    key_symbol=key['key_symbol'], entry_point=L.HANDLER)
        self.slot = dict(call_sites=[site], definition=dict(runtime_type_id=7))
        self.source = dict(signature_kind=4, shape=dict(shape, check_PC=12, interface_PC=26),
                           internal_member=dict(method=45855), classdata_member=dict(method=47111),
                           internal_constant=16, receiver_constant=19, interface_constant=27, classdata_constant=34,
                           original_entry_program=[dict(pc=0, opcode=42), self.op(1, 184, 16),
                                                   self.op(12, 182, 19), self.op(26, 184, 27)],
                           original_initializer_program=[self.op(2, 184, 34)])
        self.assigned = dict(type_id=7, source_sha256='raw',
                             methods=[dict(id=31, name='invokeInterface'), dict(id=32, name='<clinit>')])
        self.rows = [dict(method=uid, pc=pc, symbol=name, offset=i * 64,
                          relative_to_function=i * 64 if uid == 31 else 0)
                     for i, (uid, pc, name) in enumerate([(31, 1, 'boom_m45855'),
                         (31, 12, 'boom_derived_check_receiver_7'),
                         (31, 26, 'boom_derived_interface_7_27'), (32, 2, 'boom_m47111')])]

    @staticmethod
    def op(pc, opcode, constant):
        return dict(pc=pc, opcode=opcode, operand=dict(Constant=constant))

    def project(self):
        return PLAN.interface_calls(self.source, [self.assigned], [self.slot], self.rows, self.pool, self.linked)

    def test_four_calls_and_key(self):
        rows, keys = self.project()
        self.assertEqual([r['pc'] for r in rows], [1, 12, 26, 2])
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]['label'], self.rows[2]['symbol'])

    def test_wrong_receiver_or_wrapper(self):
        self.rows[1]['symbol'] = 'boom_m45861'
        with self.assertRaises(ValueError):
            self.project()
        self.slot['call_sites'][0]['label'] = 'boom_derived_interface_8_27'
        with self.assertRaises(ValueError):
            REVIEW.interface_source_calls(self.source, self.slot, 7)

    def test_helper_order(self):
        ops = self.source['original_entry_program']
        ops[2], ops[3] = ops[3], ops[2]
        with self.assertRaises(ValueError):
            REVIEW.interface_source_calls(self.source, self.slot, 7)

    def test_key_identity_and_lifetime(self):
        key = self.slot['call_sites'][0]['key_model']
        for k, value in [('constant', 13), ('source_epoch', 0), ('namespace_token', 0),
                         ('caller', dict(key['caller'], id=8))]:
            with self.subTest(key=k), patch.dict(key, {k: value}), self.assertRaises(ValueError):
                self.project()

    def test_relocations_include_receiver_and_wrapper(self):
        names = [self.rows[i]['symbol'] for i in (1, 2)]
        section = dict(raw=b'\xe8\0\0\0\0' * 2,
                       relocations=[(i * 5 + 1, 4, '00000000', (name, 0, 0)) for i, name in enumerate(names)])
        calls = REVIEW.relocations(section, 0, 10, 31, [(12, names[0]), (26, names[1])])
        self.assertEqual([r['offset'] for r in calls], [0, 5])
        with self.assertRaises(ValueError):
            REVIEW.relocations(section, 0, 10, 31, [(26, names[1])])

    def linked_image(self):
        class Image:
            base = 0x140000000
            data = bytearray(2048)

            def at(self, offset, count):
                return bytes(self.data[offset:offset + count])

            def virtual_section(self, offset, count):
                return dict(flags=0x40000000 if offset < 1024 else 0x60000000)

        image = Image()
        calls, keys = self.project()
        key, = keys
        addresses = {key['symbol']: 32, key['label']: 1100, key['handler']: 1200,
                     'receiver': 1300, 'table': 200, 'boom_t6': 300, 'boom_batch_virtual_invoke': 1400}
        packet = bytes.fromhex(key['packet'])
        image.data[32:32 + len(packet)] = packet
        image.data[1100:1112] = struct.pack('<3siBi', b'\x4c\x8d\x05', 32 - 1107, 0xe9, 1200 - 1112)
        image.data[1300:1319] = struct.pack('<3si3siBi', b'\x4c\x8d\x05', 200 - 1307,
                                            b'\x4c\x8d\x0d', 400 - 1314, 0xe9, 1400 - 1319)
        struct.pack_into('<QQ', image.data, 400, image.base + 300, image.base + 300)
        receiver = dict(label='receiver', table_symbol='table', symbolic_owner=6)
        return image, addresses, dict(slots=1, interface_keys=keys, ordinary_calls=calls, receiver=receiver)

    def test_linked_key_checks_both_jumps_and_constraints(self):
        image, addresses, plan = self.linked_image()
        LINKED.verify_interface_keys(image, addresses, plan)
        for offset in (32, 48, 400, 408, 1103, 1108, 1303, 1310, 1315):
            with self.subTest(offset=offset):
                image.data[offset] ^= 1
                with self.assertRaises(ValueError):
                    LINKED.verify_interface_keys(image, addresses, plan)
                image.data[offset] ^= 1

    def test_special_packet_cannot_be_reused(self):
        image, addresses, plan = self.linked_image()
        struct.pack_into('<I', image.data, 32 + 16, 3)
        plan['interface_keys'][0]['packet'] = image.at(32, 80).hex()
        with self.assertRaises(ValueError):
            LINKED.verify_interface_keys(image, addresses, plan)
