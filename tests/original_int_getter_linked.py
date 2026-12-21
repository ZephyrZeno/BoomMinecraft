"""Use a synthetic class and a small in-memory x64 image to exercise typed field readers."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'getter', Path(__file__).resolve().parents[1] / 'scripts/original-int-getter-linked.py')
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)


class FieldGetter(unittest.TestCase):
    base = 0x140000000

    def setUp(self):
        self.configure('I', 0xac, 1, 4, False)

    def configure(self, desc, opcode, slots, width, reference):
        self.code = bytes([42, 180, 0, 3, opcode])
        decl = dict(name='number', descriptor='()' + desc, access=1)
        self.method = dict(decl, UID=28, Class=6, declared_slot=0, Class_SHA256='b' * 64,
                           Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest(),
                           emitted_PCs=[0, 1, 4], max_locals=1, max_stack=slots, original_handlers=[])
        field = dict(name='value', descriptor=desc, access=18)
        self.raw = SimpleNamespace(name='Holder', methods=[decl], fields=[field],
                                   code=lambda _: dict(bytes=self.code, max_locals=1, max_stack=slots, handlers=[]),
                                   member={3: dict(owner='Holder', name='value', descriptor=desc)}.get)
        packed = dict(member=dict(field, index=0, owner=6), storage_bytes=width, offset=8, reference=reference)
        self.layout = dict(class_id=6, source_sha256='b' * 64, name='Holder', diagnostic=None,
                           candidate={'class': 6, 'fields': [packed], 'payload_bytes': 8+width, 'reference_prefix': 2 if reference else 1})
        self.maps = [dict(id=37, declaring_class=6, declaring_field=0, reference=reference, storage_bytes=width,
                          rows=[dict(receiver_class=6, offset=8), dict(receiver_class=9, offset=16)])]
        trace_slot = 240 if slots == 2 else 232
        self.labels = ''.join(f'boom_m28_body_L{p}:\n mov DWORD PTR [rsp+{trace_slot}], {p}\n' for p in (0, 1, 4))
        self.symbols = dict(boom_m28_body=128, boom_field_map37=480, boom_field_address=64,
                            boom_batch_field_record37=640, boom_runtime_type_map=768, boom_exception_materialize=32)
        self.data = bytearray(800)
        self.writable = False
        struct.pack_into('<3si3siBi', self.data, 480, b'\x4c\x8d\x05', 640-487,
                         b'\x4c\x8d\x0d', 768-494, 0xe9, 64-499)
        struct.pack_into('<6IQ4I', self.data, 640, 0x464d4150, 1, 2, width, int(reference), 0, self.base+672, 6, 8, 9, 16)
        marker = lambda pc: bytes.fromhex('c78424') + struct.pack('<II', trace_slot, pc)
        body = marker(0) + bytes.fromhex('488b8424 c0000000 48898424 c8000000') + marker(1)
        body += bytes.fromhex('488b8c24 c8000000 488b542430')
        self.call = 128 + len(body)
        body += b'\xe8' + struct.pack('<i', 480 - self.call - 5)
        body += bytes.fromhex('4c8b542430 41833a00 7412 41c74204 01000000 41c74208 1c000000')
        body += bytes.fromhex({1: 'eb22', 4: 'eb1e', 8: 'eb20'}[width])
        self.load = 128 + len(body)
        body += bytes.fromhex({1: '0fb600', 4: '8b00', 8: '488b00'}[width])
        body += bytes.fromhex('48898424 c8000000') + marker(4)
        self.result = 128 + len(body)
        body += bytes.fromhex('488b8424' if width == 8 else '8b8424')
        body += bytes.fromhex('c8000000')
        if desc == 'Z':
            body += bytes.fromhex('83e001')
        body += bytes.fromhex('eb0c 488b4c2430 e8')
        body += struct.pack('<i', 32 - (128 + len(body) + 4))
        body += bytes.fromhex('33c0 48898424 08010000' if slots == 2 else '33c0 48898424 00010000')
        self.data[128:128+len(body)] = body
        self.obj = dict(runtime_functions=[(128, 128+len(body), 0)])

    def at(self, addr, size):
        return bytes(self.data[addr:addr+size])

    def virtual_section(self, addr, size):
        if addr < 640:
            return dict(flags=0x60000020)
        return dict(flags=0xc0000040 if self.writable else 0x40000040)

    def check(self):
        plan = G.project(self.method, self.raw, self.layout, self.maps)
        return G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)

    def reject_changes(self, offsets):
        for at in offsets:
            with self.subTest(address=at):
                self.data[at] ^= 1
                with self.assertRaises(ValueError):
                    self.check()
                self.data[at] ^= 1

    def make_static(self):
        self.raw.methods[0].update(access=0x100a, descriptor='(LHolder;)I')
        self.method.update(self.raw.methods[0])
        self.symbols.update(boom_m28=304, boom_class6=720, boom_class_ensure32=400)
        # The existing field reader body starts at 128. Prefix the copy from argv.
        self.data[109:128] = bytes.fromhex('488b9424 08010000 488b02 48898424 c0000000')
        self.symbols['boom_m28_body'] = 109
        _, end, _ = self.obj['runtime_functions'][0]
        self.data[304:363] = bytes.fromhex(
            '4883ec48 48894c2430 4889542438 488d0d 8b010000 488b542430 e8 41000000 '
            '85c0 7404 33c0 eb0f 488b4c2430 488b542438 e8 07ffffff 4883c448 c3')
        self.obj['runtime_functions'] = [(109, end, 0), (304, 363, 0)]

    def static_plan(self):
        return G.project_static_int(self.method, self.raw, self.layout, self.maps)

    def test_static_receiver_and_int_result(self):
        self.make_static()
        plan = self.static_plan()
        result = G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)
        self.assertEqual(plan['static_receiver'], 'Holder')
        self.assertEqual(result['call']['call_RVA'], self.call)
        self.assertEqual(result['return_RVA'], self.result)
        self.assertFalse(result['execution_inferred'])
        with self.assertRaises(ValueError):
            self.check()

    def test_static_receiver_requires_exact_descriptor_and_flags(self):
        self.make_static()
        for descriptor, flags in [('()I', 9), ('(LOther;)I', 9), ('(LHolder;)Z', 9),
                                  ('(LHolder;)I', 1), ('(LHolder;)I', 0x29)]:
            with self.subTest(descriptor=descriptor, flags=flags), self.assertRaises(ValueError):
                self.raw.methods[0].update(descriptor=descriptor, access=flags)
                self.method.update(self.raw.methods[0])
                self.static_plan()

    def test_static_reader_rejects_boolean_field_and_other_local(self):
        self.configure('Z', 0xac, 1, 1, False)
        self.make_static()
        self.assertRaises(ValueError, self.static_plan)
        self.configure('I', 0xac, 1, 4, False)
        self.make_static()
        self.code = bytes.fromhex('2bb40003ac')
        self.method.update(Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest())
        self.assertRaises(ValueError, self.static_plan)

    def test_static_entry_checks_initializer_and_exception_exit(self):
        self.make_static()
        plan = self.static_plan()
        for at in (321, 331, 338, 342, 352, 354, 361):
            with self.subTest(at=at):
                self.data[at] ^= 1
                with self.assertRaises(ValueError):
                    G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)
                self.data[at] ^= 1

    def test_static_reader_checks_argument_copy_and_field_target(self):
        self.make_static()
        plan = self.static_plan()
        for at in (113, 119, 124, self.call + 1, self.load, self.result):
            with self.subTest(at=at):
                self.data[at] ^= 1
                with self.assertRaises(ValueError):
                    G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)
                self.data[at] ^= 1

    def test_static_entry_requires_own_frame_and_plan(self):
        self.make_static()
        plan = self.static_plan()
        self.obj['runtime_functions'].pop()
        with self.assertRaises(ValueError):
            G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)
        self.make_static()
        del plan['static_receiver']
        with self.assertRaises(ValueError):
            G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)

    def test_original_getter_and_subclass_record(self):
        proof = self.check()
        self.assertEqual(proof['field']['rows'], 2)
        self.assertEqual(proof['call']['call_RVA'], self.call)
        self.assertEqual((proof['load_RVA'], proof['return_RVA']), (self.load, self.result))
        self.assertFalse(proof['execution_inferred'])

    def test_boolean_load_and_integer_return(self):
        self.configure('Z', 0xac, 1, 1, False)
        proof = self.check()
        self.assertEqual((proof['load_RVA'], proof['return_RVA']), (self.load, self.result))
        self.reject_changes([self.load - 1, self.load, self.load + 1, self.result, self.result + 7,
                             self.result + 9, self.result + 29])

    def test_no_sign_extension_or_adjacent_byte_load(self):
        self.configure('Z', 0xac, 1, 1, False)
        for encoding in ('0fbe00', '0fb700', '8b0090'):
            self.data[self.load:self.load+3] = bytes.fromhex(encoding)
            with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                self.check()

    def test_boolean_reject_widened_map(self):
        self.configure('Z', 0xac, 1, 1, False)
        self.maps[0]['storage_bytes'] = 4
        self.assertRaises(ValueError, self.check)

    def test_long_getter_preserves_both_widths_and_two_slot_spill(self):
        self.configure('J', 0xad, 2, 8, False)
        proof = self.check()
        self.assertEqual((proof['load_RVA'], proof['return_RVA']), (self.load, self.result))
        self.reject_changes([self.load - 1, self.load, self.result, self.result + 9, self.result + 26])

    def test_reference_getter_uses_one_slot_and_reference_map(self):
        for desc in ('Ljava/lang/String;', '[J'):
            with self.subTest(desc=desc):
                self.configure(desc, 0xb0, 1, 8, True)
                self.assertTrue(self.check()['verified'])
                self.reject_changes([652, 656, self.load, self.result, self.result + 26])

    def virtual_reader(self):
        self.configure('LMap;', 0xb0, 1, 8, True)
        self.raw.methods[0]['access'] = self.method['access'] = 0
        origin = dict(loader='app', sha256='a' * 64)
        classes = [dict(id=i) for i in range(7)]
        classes[5].update(name='Base', origin=origin, method_ids=[24, 25])
        classes[6].update(name='Holder', origin=dict(origin, sha256='b' * 64), method_ids=[28])
        label = 'boom_batch_call_5_2_182'
        member = dict(owner='Base', name='number', descriptor='()LMap;', interface=False)
        call = dict(kind='virtual-dispatch', opcode=182, caller=24, constant=2, target=25,
                    label=label, member=member, defining_class=5)
        site = dict(caller_class=5, caller_methods=[24], class_sha256='a' * 64, label=label,
                    constant=2, opcode=182, diagnostic=None, table=17, resolved_method=25,
                    descriptor='()LMap;', dispatch=dict(symbolic_owner=5, resolved_owner=5, receiver_constraint=5,
                                                        resolved_index=1, interface=False))
        table = dict(id=17, resolved_method=25, interface=False, diagnostic=None,
                     rows=[dict(receiver=6, target=28, error=0)])
        def assignable(loader, field_type, result_type):
            return (loader, field_type, result_type) == ('app', 'LSubMap;', 'LMap;')

        return dict(sources=SimpleNamespace(classes=classes, assignable=assignable),
                    call=call, site=site, table=table)

    def public_reader(self):
        sources = self.virtual_reader()['sources']
        self.method['access'] = self.raw.methods[0]['access'] = 1
        self.raw.fields[0]['descriptor'] = self.raw.member(3)['descriptor'] = 'LSubMap;'
        self.layout['candidate']['fields'][0]['member']['descriptor'] = 'LSubMap;'
        return sources

    def test_public_reader_rechecks_widening_at_link(self):
        sources = self.public_reader()
        self.assertRaises(ValueError, self.check)
        plan = G.project(self.method, self.raw, self.layout, self.maps, sources=sources)
        args = self, self.symbols, self.obj, self.method, self.labels, plan
        self.assertEqual(G.verify(*args, sources=sources)['load_RVA'], self.load)
        self.assertRaises(ValueError, G.verify, *args)
        sources.assignable = lambda *_: False
        self.assertRaises(ValueError, G.verify, *args, sources=sources)
        self.assertRaises(ValueError, G.project, self.method, self.raw, self.layout, self.maps, sources=sources)

    def test_public_reader_loader_comes_from_implementation(self):
        sources = self.public_reader()
        sources.classes[5]['origin']['loader'] = 'bootstrap'
        plan = G.project(self.method, self.raw, self.layout, self.maps, sources=sources)
        sources.classes[6]['origin']['loader'] = 'bootstrap'
        self.assertRaises(ValueError, G.verify, self, self.symbols, self.obj, self.method,
                          self.labels, plan, sources=sources)

    def test_public_reader_requires_original_slot_and_owner(self):
        for change in [dict(id=3), dict(method_ids=[29]), dict(name='Other'),
                       dict(origin=dict(loader='app', sha256='c' * 64))]:
            with self.subTest(change=change):
                sources = self.public_reader()
                plan = G.project(self.method, self.raw, self.layout, self.maps, sources=sources)
                sources.classes[6].update(change)
                self.assertRaises(ValueError, G.verify, self, self.symbols, self.obj, self.method,
                                  self.labels, plan, sources=sources)
                self.assertRaises(ValueError, G.project, self.method, self.raw, self.layout, self.maps, sources=sources)

    def test_public_loader_cannot_grant_nonpublic_access(self):
        for access in (0, 2, 4):
            with self.subTest(access=access):
                sources = self.public_reader()
                self.method['access'] = self.raw.methods[0]['access'] = access
                self.assertRaises(ValueError, G.project, self.method, self.raw, self.layout, self.maps, sources=sources)

    def test_public_widening_still_checks_exact_machine_load(self):
        sources = self.public_reader()
        plan = G.project(self.method, self.raw, self.layout, self.maps, sources=sources)
        self.data[self.load] ^= 1
        self.assertRaises(ValueError, G.verify, self, self.symbols, self.obj, self.method,
                          self.labels, plan, sources=sources)

    def test_package_reader_requires_virtual_evidence_and_checks_linked_load(self):
        evidence = self.virtual_reader()
        self.assertRaises(ValueError, self.check)
        plan = G.project_package_virtual(self.method, self.raw, self.layout, self.maps, **evidence)
        result = G.verify(self, self.symbols, self.obj, self.method, self.labels, plan)
        self.assertEqual(result['load_RVA'], self.load)
        self.data[self.load] ^= 1
        self.assertRaises(ValueError, G.verify, self, self.symbols, self.obj, self.method, self.labels, plan)

    def test_package_reader_requires_same_runtime_package_and_declarations(self):
        for change in ('package', 'loader', 'hash', 'slot', 'receiver', 'caller', 'method'):
            with self.subTest(change=change):
                e = self.virtual_reader()
                if change == 'package':
                    e['sources'].classes[5]['name'] = e['call']['member']['owner'] = 'other/Base'
                elif change == 'loader':
                    e['sources'].classes[6]['origin']['loader'] = 'other'
                elif change == 'hash':
                    e['site']['class_sha256'] = 'b' * 64
                elif change == 'slot':
                    e['site']['dispatch']['resolved_index'] = 0
                elif change == 'receiver':
                    e['sources'].classes[6]['method_ids'] = [27]
                elif change == 'caller':
                    e['call']['caller'] = 23
                else:
                    e['call']['member']['name'] = 'another'
                self.assertRaises(ValueError, G.project_package_virtual, self.method, self.raw,
                                  self.layout, self.maps, **e)

    def test_package_reader_checks_reference_widening_at_source_and_link(self):
        e = self.virtual_reader()
        self.raw.fields[0]['descriptor'] = self.layout['candidate']['fields'][0]['member']['descriptor'] = 'LSubMap;'
        self.raw.member(3)['descriptor'] = 'LSubMap;'
        plan = G.project_package_virtual(self.method, self.raw, self.layout, self.maps, **e)
        args = self, self.symbols, self.obj, self.method, self.labels, plan
        self.assertTrue(G.verify(*args, sources=e['sources'])['verified'])
        self.assertRaises(ValueError, G.verify, *args)
        e['sources'].assignable = lambda *_: False
        self.assertRaises(ValueError, G.verify, *args, sources=e['sources'])
        self.assertRaises(ValueError, G.project_package_virtual, self.method, self.raw,
                          self.layout, self.maps, **e)

    def test_widening_excludes_scalars_and_arrays(self):
        sources = SimpleNamespace(assignable=lambda *_: True)
        for field, result in [('J', 'LMap;'), ('I', 'Z'), ('[I', 'LMap;'), ('LMap;', '[I')]:
            with self.subTest(field=field, result=result):
                self.assertFalse(G.GETTER.valid_return(field, result, sources=sources, loader='app'))

    def test_package_reader_rejects_invalid_dispatch(self):
        for change in ('failed', 'wrong', 'duplicate', 'interface', 'table', 'constraint', 'bounds', 'missing'):
            with self.subTest(change=change):
                e = self.virtual_reader()
                rows = e['table']['rows']
                if change == 'failed':
                    rows[0]['error'] = 14
                elif change == 'wrong':
                    rows[0]['target'] = 29
                elif change == 'duplicate':
                    rows.append(rows[0].copy())
                elif change == 'interface':
                    e['table']['interface'] = True
                elif change == 'table':
                    e['site']['table'] += 1
                elif change == 'constraint':
                    e['site']['dispatch']['receiver_constraint'] = 6
                elif change == 'bounds':
                    e['sources'].classes.pop()
                else:
                    rows.clear()
                self.assertRaises(ValueError, G.project_package_virtual, self.method, self.raw,
                                  self.layout, self.maps, **e)

    def test_package_reader_does_not_relax_other_access_rules(self):
        for access in (1, 2, 4, 8, 32, 0x100, 0x400):
            with self.subTest(access=access):
                e = self.virtual_reader()
                self.raw.methods[0]['access'] = self.method['access'] = access
                self.assertRaises(ValueError, G.project_package_virtual, self.method, self.raw,
                                  self.layout, self.maps, **e)

    def test_lookalike_eight_byte_map_is_rejected(self):
        self.configure('J', 0xad, 2, 8, False)
        self.maps[0]['reference'] = True
        self.assertRaises(ValueError, self.check)
        self.configure('Ljava/lang/String;', 0xb0, 1, 8, True)
        self.layout['candidate']['reference_prefix'] = 1
        self.assertRaises(ValueError, self.check)

    def test_original_return_and_stack_size_must_agree(self):
        for desc, ret, slots, ref in [('J', 0xac, 2, False), ('J', 0xad, 1, False),
                                      ('[J', 0xb0, 2, True), ('[J', 0xad, 1, True)]:
            with self.subTest(desc=desc, ret=ret, slots=slots):
                self.configure(desc, ret, slots, 8, ref)
                self.assertRaises(ValueError, self.check)

    def test_wrong_typed_plan_is_rejected_even_with_intact_machine_code(self):
        self.configure('J', 0xad, 2, 8, False)
        plan = G.project(self.method, self.raw, self.layout, self.maps)
        plan['site']['storage_bytes'] = 4
        self.assertRaises(ValueError, G.verify, self, self.symbols, self.obj, self.method, self.labels, plan)

    def test_skip_static_synchronized_and_changed_code(self):
        for flags in (9, 33):
            self.method['access'] = self.raw.methods[0]['access'] = flags
            with self.assertRaises(ValueError):
                self.check()
        self.method['access'] = self.raw.methods[0]['access'] = 1
        self.code = bytes.fromhex('2bb40003ac')
        self.method.update(Code_hex=self.code.hex(), Code_SHA256=sha256(self.code).hexdigest())
        with self.assertRaises(ValueError):
            self.check()

    def test_untrusted_layout_or_unrelated_field(self):
        self.maps[0]['rows'][0]['offset'] = 4
        with self.assertRaises(ValueError):
            self.check()
        self.maps[0]['rows'][0]['offset'] = 8
        self.raw.member(3)['owner'] = 'Other'
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_adapter_or_runtime_target(self):
        self.reject_changes([480, 483, 490, 494, 495, self.call+1])

    def test_wrong_record_or_subclass_offset(self):
        self.reject_changes([640, 648, 652, 656, 664, 672, 676, 680, 684])
        self.writable = True
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_receiver_exception_or_load(self):
        self.reject_changes([143, self.call-9, self.call-1, self.call+15, self.load-1,
                             self.load, self.load+1, self.load+6])

    def test_wrong_return_or_throw(self):
        self.reject_changes([self.result+3, self.result+8, self.result+15, self.result+19, self.result+26])


if __name__ == '__main__':
    unittest.main()
