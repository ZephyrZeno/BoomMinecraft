"""Map Java stops and class initialization failures to a verified dispatch without inferring a receiver."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location(
    'initializer', Path(__file__).resolve().parents[1] / 'scripts/original-initializer-dispatch.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class InitializerDispatch(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_4_6_185'
        self.member = dict(name='read', descriptor='()I', owner='demo/Reader', interface=True)
        self.site = dict(label=self.label, opcode=185, constant=6, caller_class=4, class_sha256='class',
                         descriptor='()I', caller_methods=[9], table=20, diagnostic=None,
                         dispatch=dict(interface=True), resolved_method=23)
        self.rows = [dict(receiver=r, target=t, error=0) for r, t in [(1, 17), (2, 17), (3, 19)]]
        self.table = dict(id=20, diagnostic=None, resolved_method=23, interface=True, rows=self.rows)
        self.selection = dict(selected_methods={'9': dict(source_sha256='class', code_sha256='code', class_id=4)},
                              unprovided_diagnostic_symbols=['boom_m17'], selected_dispatch_tables={'20': self.table},
                              selected_dispatch_sites={self.label: self.site}, dispatch_rows_pruned=False)
        self.failure = dict(class_id=8, PC=12, UID=9, depth=3, kind=0xb001)
        outer = dict(class_id=5, PC=40, UID=7, depth=2, kind=0xb001)
        self.op = dict(pc=12, next=17, opcode=185, operand=dict(Interface=dict(constant=6, count=1)))
        method = dict(UID=9, ClassID=4, Code_SHA256='code', origin=dict(sha256='class'))
        loc = dict(original=method, operation=self.op, member=self.member)
        self.stop = dict(verified=True, before_main=False, next_is_original_Java_Code_gap=True,
                         direct_caller_inferred=False, failures=[self.failure, outer],
                         class_failure_locations={'8': loc}, diagnostic=dict(canonical_symbol='boom_m17'),
                         target=dict(UID=17, name='read', descriptor='()I'))
        self.call = dict(caller=9, PC=12, end_PC=17, label=self.label, constant=6, opcode=185,
                         call_RVA=601, adapter_RVA=901, member=deepcopy(self.member))

    def locate(self):
        return M.locate(self.selection, self.stop, [self.call])

    def test_deepest_record_and_inherited_target(self):
        result = self.locate()
        self.assertEqual(result['possible_receivers'], [1, 2])
        self.assertEqual(result['failure'], self.failure)
        self.assertEqual(result['invoke'], self.call)
        self.assertFalse(result['execution_inferred'])

    def test_virtual_call(self):
        label = 'boom_batch_call_4_6_182'
        self.member['interface'] = self.table['interface'] = self.site['dispatch']['interface'] = False
        self.site.update(opcode=182, label=label)
        self.op.update(opcode=182, next=15, operand=dict(Constant=6))
        self.call.update(opcode=182, end_PC=15, label=label, member=deepcopy(self.member))
        self.selection['selected_dispatch_sites'] = {label: self.site}
        self.assertEqual(self.locate()['invoke']['opcode'], 182)

    def test_no_failure(self):
        self.stop['failures'].clear()
        self.assertIsNone(self.locate())

    def test_tied_deepest_records(self):
        self.stop['failures'][1]['depth'] = self.failure['depth']
        self.assertIsNone(self.locate())

    def shared_location(self):
        args = self.linked_fixture()
        loc = self.stop['class_failure_locations']['8']
        self.stop.update(failures=[dict(self.failure, class_id=k) for k in (8, 5, 11)],
                         class_failure_location=loc,
                         class_failure_locations={k: deepcopy(loc) for k in ('8', 5, '11')})
        return args

    def test_shared_invoke_preserves_all_failures_and_receivers(self):
        result = M.verify_linked(*self.shared_location())
        self.assertEqual(result['matching_failures'], self.stop['failures'])
        self.assertIsNone(result['failure'])
        self.assertNotIn('class_id', result['position'])
        self.assertEqual(result['possible_receivers'], [1, 2])
        self.assertFalse(result['execution_inferred'])

    def test_shared_location_cannot_hide_different_instruction(self):
        for column in ('UID', 'PC'):
            with self.subTest(column=column):
                args = self.shared_location()
                self.stop['failures'][2][column] += 1
                self.assertRaises(ValueError, M.verify_linked, *args)

    def test_shared_location_cannot_hide_different_member(self):
        args = self.shared_location()
        self.stop['class_failure_locations'][5]['member']['name'] = 'other'
        self.assertRaises(ValueError, M.verify_linked, *args)

    def test_each_tied_class_needs_unique_evidence(self):
        for change in ('duplicate', 'missing', 'ambiguous'):
            with self.subTest(change=change):
                args = self.shared_location()
                locations = self.stop['class_failure_locations']
                if change == 'duplicate':
                    self.stop['failures'][1]['class_id'] = 8
                elif change == 'missing':
                    del locations[5]
                else:
                    locations['5'] = locations[5]
                self.assertRaises(ValueError, M.verify_linked, *args)

    def test_unrelated_kind_does_not_share_invoke(self):
        args = self.shared_location()
        self.stop['failures'][1]['kind'] = 0
        self.assertIsNone(M.verify_linked(*args))

    def test_unrelated_target(self):
        self.stop['target']['UID'] = 42
        self.assertIsNone(self.locate())

    def test_not_an_invoke(self):
        self.op['opcode'] = 178
        self.assertIsNone(self.locate())

    def test_wrong_original_pc(self):
        self.failure['PC'] += 1
        self.assertRaises(ValueError, self.locate)

    def test_changed_class_digest(self):
        self.site['class_sha256'] = 'changed'
        self.assertRaises(ValueError, self.locate)

    def test_changed_code_digest(self):
        self.selection['selected_methods']['9']['code_sha256'] = 'changed'
        self.assertRaises(ValueError, self.locate)

    def test_different_linked_member(self):
        self.call['member']['name'] = 'write'
        self.assertRaises(ValueError, self.locate)

    def test_repeated_call(self):
        self.assertRaises(ValueError, M.locate, self.selection, self.stop, [self.call, self.call])

    def test_missing_address(self):
        self.call['call_RVA'] = 0
        self.assertRaises(ValueError, self.locate)

    def test_target_already_selected(self):
        self.selection['selected_methods']['17'] = {}
        self.assertRaises(ValueError, self.locate)

    def test_changed_diagnostic(self):
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m19'
        self.assertRaises(ValueError, self.locate)

    def test_live_integer_location_keys(self):
        locations = self.stop['class_failure_locations']
        locations[8] = locations.pop('8')
        self.assertEqual(self.locate()['possible_receivers'], [1, 2])

    def test_ambiguous_location_keys(self):
        locations = self.stop['class_failure_locations']
        locations[8] = locations['8']
        self.assertRaises(ValueError, self.locate)

    def linked_fixture(self):
        class Image:
            base = 0x140000000

            def at(self, rva, size):
                return bytes(self.data[rva:rva + size])

            def virtual_section(self, rva, size):
                return dict(flags=0x60000000 if rva < 1400 else 0x40000000)

        image = Image()
        data = image.data = bytearray(4096)
        symbols = {self.label: 901, 'boom_batch_virtual_invoke': 960, 'boom_m17': 1000, 'boom_m19': 1100,
                   'boom_diagnostic_stop_context': 1150, 'boom_batch_vtable20': 1600,
                   'boom_batch_vconstraints_' + self.label: 1728, 'boom_t4': 1800,
                   'boom_diagnostic_pool': 1904, 'boom_diagnostic_rows': 2000}
        self.site['dispatch'].update(symbolic_owner=4, receiver_constraint=4)
        self.table.update(array_target=None, array_error=13)
        self.stop.update(actual_build='build', actual_PE='pe')
        self.stop['target'].update(ClassID=1, already_selected_Code=False)
        self.stop['diagnostic'].update(row=1, DWORDs=[1, 1, 1, 17, 0, 0])

        def relative(pc, opcode, target):
            prefix = bytes.fromhex(opcode)
            end = pc + len(prefix)
            data[pc:end] = prefix
            struct.pack_into('<i', data, end, target - end - 4)

        relative(601, 'e8', 901)
        relative(901, '4c8d05', 1600)
        relative(908, '4c8d0d', 1728)
        relative(915, 'e9', 960)
        relative(1000, '488d15', 2000)
        relative(1007, '4c8d05', 1904)
        relative(1014, 'e9', 1150)
        base = image.base
        struct.pack_into('<4I2Q2I', data, 1600, 0x56445350, 1, 3, 0, base + 1640, 0, 13, 0)
        for index, target in enumerate((1000, 1000, 1100)):
            struct.pack_into('<IIQ', data, 1640 + index * 16, index + 1, 0, base + target)
        struct.pack_into('<QQ', data, 1728, base + 1800, base + 1800)
        struct.pack_into('<4IQ2I', data, 1904, 0x44535450, 1, 0, 1, base + 2000, 48, 32)
        struct.pack_into('<6I3Q', data, 2000, 1, 1, 1, 17, 0, 0, base + 2080, 0, 0)
        data[2080:2089] = b'boom_m17\0'
        return image, symbols, self.selection, self.stop, [self.call]

    def test_linked_preserves_all_receivers_without_inferring_execution(self):
        result = M.verify_linked(*self.linked_fixture())
        self.assertTrue(result['verified'])
        self.assertEqual(result['possible_receivers'], [1, 2])
        self.assertEqual(result['dispatch'], dict(tables=1, sites=1, rows=3))
        self.assertEqual(result['pending_diagnostic'], 'boom_m17')
        self.assertFalse(result['execution_inferred'])
        self.assertFalse(result['linked_new_body'])

    def object_fixture(self):
        self.label = 'boom_batch_call_4_6_182'
        self.member.update(name='hashCode', owner='java/lang/Object', interface=False)
        self.table.update(interface=False, resolved_method=19)
        self.site['dispatch'].update(interface=False)
        self.site.update(label=self.label, opcode=182, resolved_method=19)
        self.selection['selected_dispatch_sites'] = {self.label: self.site}
        self.selection['selected_methods']['19'] = dict(class_id=3, name='hashCode', descriptor='()I')
        self.stop['target']['name'] = 'hashCode'
        self.op.update(opcode=182, next=15, operand=dict(Constant=6))
        self.call.update(label=self.label, opcode=182, end_PC=15, member=deepcopy(self.member))
        args = self.linked_fixture()
        image = args[0]
        self.table.update(array_target=19, array_error=0)
        struct.pack_into('<4I2Q2I', image.data, 1600, 0x56445350, 1, 5, 0,
                         image.base + 1640, image.base + 1100, 0, 0)
        for index, receiver in enumerate((6, 7)):
            struct.pack_into('<IIQ', image.data, 1688 + index * 16, receiver, 0, image.base + 1000)

        def lookup(loader, name):
            self.assertEqual((loader, name), ('bootstrap', 'java/lang/Object'))
            return dict(id=3, method_ids=[19])

        def generated(cid, parent):
            return dict(class_id=cid, type_id=cid, class_mirror=dict(superclass=parent), methods=[])

        prefix = dict(generated=[generated(6, 1)])
        namespace = dict(type_capacity=8, all_normal_additions=[], all_slots=[],
                         all_named_additions=[generated(7, 6)])
        return args, (SimpleNamespace(lookup=lookup), prefix, namespace)

    def test_generated_inherited_receivers_do_not_mutate_original_selection(self):
        args, context = self.object_fixture()
        original = deepcopy(self.selection)
        result = M.verify_linked(*args, generated_context=context)
        self.assertEqual(result['original_row_count'], 3)
        self.assertEqual(result['possible_receivers'], [1, 2, 6, 7])
        self.assertEqual(result['dispatch']['rows'], 5)
        self.assertFalse(result['execution_inferred'])
        self.assertEqual(self.selection, original)

    def interface_object_fixture(self):
        args, (sources, prefix, namespace) = self.object_fixture()
        root = dict(id=3, method_ids=[19], name='java/lang/Object', origin=dict(loader='bootstrap'))
        sources.lookup = lambda loader, name: root
        sources.raw = lambda cls: SimpleNamespace(methods=[dict(access=0x101, name='hashCode', descriptor='()I')])
        self.table['interface'] = True
        self.site['dispatch'].update(interface=True, resolved_owner=3, resolved_index=0)
        self.site.update(opcode=185, label='boom_batch_call_4_6_185')
        self.selection['selected_dispatch_sites'] = {self.site['label']: self.site}
        return sources, self.selection, self.table, prefix, namespace

    def test_generated_receivers_through_interface_resolving_to_object(self):
        args = self.interface_object_fixture()
        result = M.expand_object_table(*args)
        self.assertTrue(result['interface'])
        self.assertEqual(result['rows'][3:], [dict(receiver=i, target=17, error=0) for i in (6, 7)])
        self.assertEqual(len(self.table['rows']), 3)

    def test_interface_requires_the_actual_object_declaration(self):
        args = self.interface_object_fixture()
        for key in ('resolved_owner', 'resolved_index'):
            with self.subTest(key=key):
                self.site['dispatch'][key] += 1
                self.assertRaises(ValueError, M.expand_object_table, *args)
                self.site['dispatch'][key] -= 1
        self.selection['selected_dispatch_sites'].clear()
        self.assertRaises(ValueError, M.expand_object_table, *args)

    def test_mismatched_generated_table(self):
        args, context = self.object_fixture()
        self.assertRaises(ValueError, M.verify_linked, *args)
        args[0].data[1712] ^= 1
        self.assertRaises(ValueError, M.verify_linked, *args, generated_context=context)

    def test_generated_table_requires_original_declaration_and_unique_receivers(self):
        args, context = self.object_fixture()
        self.selection['selected_methods']['19']['name'] = 'other'
        self.assertRaises(ValueError, M.verify_linked, *args, generated_context=context)
        self.selection['selected_methods']['19']['name'] = 'hashCode'
        context[2]['all_named_additions'].extend(context[1]['generated'])
        self.assertRaises(ValueError, M.verify_linked, *args, generated_context=context)

    def context_fixture(self):
        args = self.linked_fixture()
        location = self.stop['class_failure_locations'].pop('8')
        location['original']['already_selected_Code'] = True
        self.stop.update(failures=[], caller=None, context_location=location,
                         original_Context=dict(UID=9, PC=12, kind=0xb001, depth=0))
        return args

    def test_linked_context_without_class_failure(self):
        result = M.verify_linked(*self.context_fixture())
        self.assertTrue(result['verified'])
        self.assertIsNone(result['failure'])
        self.assertEqual(result['position'], self.stop['original_Context'])
        self.assertEqual(result['possible_receivers'], [1, 2])
        self.assertFalse(result['execution_inferred'])
        self.assertFalse(result['linked_new_body'])

    def test_context_requires_matching_instruction(self):
        args = self.context_fixture()
        self.stop['original_Context']['PC'] += 1
        self.assertRaises(ValueError, M.verify_linked, *args)

    def test_context_requires_selected_original(self):
        args = self.context_fixture()
        self.stop['context_location']['original']['already_selected_Code'] = False
        self.assertRaises(ValueError, M.verify_linked, *args)

    def test_context_with_another_stop_kind(self):
        args = self.context_fixture()
        self.stop['original_Context']['kind'] = 0xb002
        self.assertIsNone(M.verify_linked(*args))

    def test_context_rejects_conflicting_sources(self):
        args = self.context_fixture()
        location = self.stop['context_location']
        for key in ('class_failure_location', 'class_failure_locations', 'caller'):
            with self.subTest(key=key):
                self.stop[key] = {'8': location} if key == 'class_failure_locations' else location
                self.assertRaises(ValueError, M.verify_linked, *args)
                self.stop.pop(key)

    def test_context_cannot_override_tied_failures(self):
        args = self.context_fixture()
        self.stop['failures'] = [self.failure, dict(self.failure, class_id=7)]
        self.assertIsNone(M.verify_linked(*args))

    def test_linked_non_invoke_is_unrelated(self):
        args = self.linked_fixture()
        self.op['opcode'] = 178
        self.assertIsNone(M.verify_linked(*args))

    def test_linked_call_and_adapter_destinations(self):
        for offset in (601, 602, 904, 911, 916):
            with self.subTest(offset=offset):
                args = self.linked_fixture()
                args[0].data[offset] ^= 1
                self.assertRaises(ValueError, M.verify_linked, *args)

    def test_linked_nonmatching_receiver_and_constraints(self):
        for offset in (1632, 1680, 1728, 1736):
            with self.subTest(offset=offset):
                args = self.linked_fixture()
                args[0].data[offset] ^= 1
                self.assertRaises(ValueError, M.verify_linked, *args)

    def test_linked_diagnostic_directory_label_and_helper(self):
        for offset in (1003, 1010, 1015, 1904, 2008, 2012, 2087):
            with self.subTest(offset=offset):
                args = self.linked_fixture()
                args[0].data[offset] ^= 1
                self.assertRaises(ValueError, M.verify_linked, *args)

    def test_linked_diagnostic_source_mismatch(self):
        args = self.linked_fixture()
        self.stop['diagnostic']['DWORDs'][2] = 2
        self.assertRaises(ValueError, M.verify_linked, *args)

    def adapter_group(self):
        image, symbols, _, _, _ = self.linked_fixture()
        # Distinct bytecode positions can share the exact same constant and adapter.
        second = dict(self.call, PC=21, end_PC=26, call_RVA=631)
        struct.pack_into('<Bi', image.data, 631, 0xe8, 901 - 636)
        return image, symbols, [self.call, second], {self.label: self.site}

    def test_shared_adapter_keeps_both_calls(self):
        result = M.ADAPTERS.verify(*self.adapter_group())
        self.assertEqual(result['calls'], 2)
        self.assertEqual(list(result['adapters']), [self.label])
        self.assertFalse(result['execution_inferred'])

    def test_shared_adapter_checks_every_branch(self):
        image, symbols, calls, sites = self.adapter_group()
        image.data[632] ^= 1
        self.assertRaises(ValueError, M.ADAPTERS.verify, image, symbols, calls, sites)

    def test_reused_machine_call_rejected(self):
        args = self.adapter_group()
        args[2][1]['call_RVA'] = self.call['call_RVA']
        self.assertRaises(ValueError, M.ADAPTERS.verify, *args)

    def test_duplicate_bytecode_position_rejected(self):
        args = self.adapter_group()
        args[2][1].update(PC=12, end_PC=17)
        self.assertRaises(ValueError, M.ADAPTERS.verify, *args)

    def test_all_requested_sites_need_a_caller(self):
        args = self.adapter_group()
        args[3]['boom_batch_call_4_9_182'] = dict(self.site, constant=9)
        self.assertRaises(ValueError, M.ADAPTERS.verify, *args)

    def test_wrong_caller_constant_or_successor(self):
        for key in ('caller', 'constant', 'opcode', 'end_PC', 'adapter_RVA'):
            with self.subTest(key=key):
                args = self.adapter_group()
                args[2][1][key] += 1
                self.assertRaises(ValueError, M.ADAPTERS.verify, *args)

    def test_shared_virtual_adapter(self):
        image, symbols, calls, _ = self.adapter_group()
        label = 'boom_batch_call_4_6_182'
        for call in calls:
            call.update(opcode=182, label=label, end_PC=call['PC'] + 3)
        symbols[label] = symbols.pop(self.label)
        symbols['boom_batch_vconstraints_' + label] = symbols.pop('boom_batch_vconstraints_' + self.label)
        site = dict(self.site, label=label, opcode=182, dispatch=dict(interface=False))
        result = M.ADAPTERS.verify(image, symbols, calls, {label: site})
        self.assertEqual(result['adapters'][label], dict(adapter_RVA=901, table_RVA=1600, constraint_RVA=1728))

    def test_dispatch_helper_must_be_executable(self):
        image, symbols, calls, sites = self.adapter_group()
        symbols['boom_batch_virtual_invoke'] = 1760
        struct.pack_into('<i', image.data, 916, 1760 - 920)
        self.assertRaises(ValueError, M.ADAPTERS.verify, image, symbols, calls, sites)
