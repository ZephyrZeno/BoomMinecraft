"""Admission of complete Main batches across intervening method-only links."""
from copy import deepcopy
from hashlib import sha256
import unittest

from management_library import load
from original_source_delta import selection


M = load('original-entry-runtime-batch')
G = M.GUARD


def obj(name):
    return dict(path=name + '.obj', digest=dict(size=40, sha256=sha256(name.encode()).hexdigest()))


def row(role, before, after):
    return dict(role=role, previous=obj(before) if before else None, object=obj(after),
                complete_COFF_equal=True)


def report(*units):
    return dict(verified=True, actual_parent='current', actual_PE='image', namespace='next',
                selection='patch', units=list(units), executed=False, linked=False)


class RuntimeBatch(unittest.TestCase):
    def setUp(self):
        self.bank = dict(verified=True, objects=list(map(obj, ['a', 'b', 'c', 'm', 'helper'])),
                         changed_units=[row('dispatch', 'old-a', 'a'), row('fields', 'old-b', 'b'),
                                        row('ConstantPool-ROM', 'old-c', 'c'), row('methods', None, 'm')])
        self.history = [dict(verified=True, objects=list(map(obj, ['d', 'b', 'c', 'm', 'e', 'helper'])),
                             changed_units=[row('dispatch', 'a', 'd'), row('other', None, 'e')])]
        digest = sha256(G.STACK.STACK_CHECK).hexdigest()
        helper = dict(index=None, policy=dict(sites=0, projected_sha256=digest), object=obj('helper'))
        self.guard = dict(verified=True, objects=deepcopy(self.history[0]['objects']), sites=0, changes=[helper])
        self.early = dict(report(row('methods', None, 'n'), row('dispatch', 'd', 'new-d')),
                          missing=[], duplicates=[], imports=['field', 'previous', 'allocate'],
                          exported=dict(method=obj('n')),
                          runtime=dict(allocate=dict(export=12, prior_import=dict(
                              module='boom-runtime.dll', iat=16, thunk=14))),
                          owners=dict(method=[obj('n')], field=[obj('b')], previous=[obj('m')],
                                      allocate=[obj('runtime')]))
        self.slots = G.compose(self.guard, self.early['units'], required_roles=['methods', 'dispatch'],
                               additions=['methods'])
        rom = dict(row('ConstantPool-ROM', 'c', 'new-c'), object_digest=obj('new-c')['digest'],
                   complete_byte_stream_digest_equal=True)
        self.reports = [report(rom), report(row('fields', 'b', 'new-b'))]

    def build(self, trace_symbols=(), dispatch=None, read=None, constructors=None):
        return M.compose(self.bank, self.history, self.guard, self.early, self.slots, self.reports,
                         parent='current', pe='image', namespace='next', selection='patch', runtime=obj('runtime'),
                         trace_symbols=trace_symbols, dispatch=dispatch, read=read, constructors=constructors)

    def constructor_batch(self):
        old = row(M.CONSTRUCTOR_STOPS, 'previous', 'stops')
        for group in self.bank, self.history[0], self.guard:
            group['objects'].insert(3, old['object'])
        self.bank['changed_units'][0]['role'] = self.history[0]['changed_units'][0]['role'] = 'selected-dispatch'
        self.early['units'][1]['role'] = 'selected-dispatch'
        unit = dict(row(M.CONSTRUCTOR_STOPS, 'stops', 'remaining'), original_assembly=obj('old-source'),
                    assembly=obj('source'), projected_sha256=obj('source')['digest']['sha256'])
        self.early['units'].append(unit)
        self.early['entry'] = 'entry'
        for symbol in ('boom_m7', 'boom_m7_body'):
            self.early['exported'][symbol] = obj('n')
            self.early['owners'][symbol] = [obj('n')]
        self.slots = G.compose(self.guard, self.early['units'], additions=['methods'],
                               required_roles=['methods', 'selected-dispatch', M.CONSTRUCTOR_STOPS])
        method = dict(class_id=5, name='<init>', descriptor='()V', source_sha256='cls', code_sha256='code')
        retired = dict(UID=7, Class=5, slot=2, symbol='boom_m7', descriptor='()V',
                       original_Class_SHA256='cls', original_Code_SHA256='code')
        candidate = dict(method=7, slot=2, owner=5, descriptor='()V', available=True, target_emitted=True,
                         source_sha256='cls', code_sha256='code')
        data = dict(update=dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                                old_Source_sha256='original', new_Source_sha256=obj('directory')['digest']['sha256'],
                                added_ready_indices=[9], changed_indices=[9]),
                    retirement=dict(verified=True, retired=[retired], shared_helper_and_all_other_PROCs_exact=True,
                                    whole_Source_inverse=True, previous_Source_SHA256=obj('old-source')['digest']['sha256'],
                                    new_Source_SHA256=unit['projected_sha256']),
                    linked=dict(sites=[dict(index=9, row=candidate)]))
        bank = dict(verified=True, objects=[old['object'], obj('helper')], changed_units=[old])
        proof = dict(verified=True, actual_build='current', actual_PE='image', selection='patch', entry='entry',
                     previous=dict(object=obj('d'), projected_sha256='original'), units=[unit],
                     directory_update='change', directory_assembly=obj('directory'), linked=False, executed=False)
        files = dict(entry=dict(verified=True, selection='patch', constructors=['boom_m7']),
                     patch=dict(additions=dict(selected_methods={'7': method})), change=data)
        return dict(constructors=(bank, proof), read=files.__getitem__), files

    def test_constructor_batch_replaces_proven_slot_and_rebinds_entry(self):
        args, _ = self.constructor_batch()
        result = self.build(**args)
        self.assertEqual(result['slots']['objects'][3], obj('remaining'))
        self.assertEqual(result['owners']['boom_m7'], result['owners']['boom_m7_body'])
        self.assertRaisesRegex(ValueError, 'predecessor', self.build)

    def test_constructor_batch_checks_owner_even_after_an_earlier_retirement(self):
        args, _ = self.constructor_batch()
        bank, proof = args['constructors']
        self.bank['changed_units'].append(deepcopy(bank['changed_units'][0]))
        self.build(**args)
        proof['previous']['object'] = obj('a')
        self.assertRaisesRegex(ValueError, 'physical owner', self.build, **args)

    def test_constructor_batch_rejects_changed_selection_or_assembly(self):
        args, data = self.constructor_batch()
        method = data['patch']['additions']['selected_methods']['7']
        method['code_sha256'] = 'other'
        self.assertRaisesRegex(ValueError, 'declaration', self.build, **args)
        method['code_sha256'] = 'code'
        data['change']['retirement']['new_Source_SHA256'] = 'wrong'
        self.assertRaisesRegex(ValueError, 'source or directory', self.build, **args)

    def test_constructor_batch_rejects_extra_or_disabled_rows(self):
        args, data = self.constructor_batch()
        sites = data['change']['linked']['sites']
        sites.append(deepcopy(sites[0]))
        self.assertRaisesRegex(ValueError, 'coverage', self.build, **args)
        sites.pop()
        sites[0]['row']['available'] = False
        self.assertRaisesRegex(ValueError, 'declaration', self.build, **args)

    def test_constructor_batch_rejects_split_body_and_stale_image(self):
        args, _ = self.constructor_batch()
        self.early['owners']['boom_m7_body'] = [obj('stops')]
        self.assertRaisesRegex(ValueError, 'guarded body', self.build, **args)
        args['constructors'][1]['actual_PE'] = 'other'
        self.assertRaisesRegex(ValueError, 'another batch', self.build, **args)

    def test_unchanged_constructor_stops_need_no_replacement(self):
        old = row(M.CONSTRUCTOR_STOPS, 'previous', 'stops')
        for group in self.bank, self.history[0], self.guard:
            group['objects'].insert(3, old['object'])
        self.bank['changed_units'].append(old)
        self.slots = G.compose(self.guard, self.early['units'], required_roles=['methods', 'dispatch'],
                               additions=['methods'])
        self.assertEqual(self.build()['slots']['objects'][3], obj('stops'))

    def distributed(self):
        owner = obj('codec')
        self.bank['objects'].insert(3, owner)
        self.history[0]['objects'].insert(3, owner)
        self.guard['objects'].insert(3, owner)
        unit = row('codecs', 'codec', 'new-codec')
        self.early['units'].append(unit)
        self.slots = G.compose(self.guard, self.early['units'],
                               required_roles=['methods', 'dispatch', 'codecs'], additions=['methods'])
        label = 'boom_batch_vtable17'
        owners = dict(verified=True, actual_build='current', actual_PE='image',
                      owners={label: owner}, tables={label: dict(resolved_method=10)})
        entries = [dict(id=17, resolved_method=10, old_rows=2, new_rows=3, appended_receiver_types=[99])]
        proof = dict(exact_complete_source_inverse=True, replaced_object=owner)
        source = dict(report(), selected='patch', parts=[dict(machine=unit, changes=entries, proof=proof,
                                                             unit=dict(object=owner, role='codecs'))])
        machine = dict(report(), auxiliary=[unit], tables=[17], old_rows=2, added_rows=1,
                       all_original_prefixes_equal=True, all_original_prefix_relocations_equal=True,
                       all_new_receivers_matched=True, all_new_targets_matched=True)
        return owners, source, machine

    def initializer(self):
        dispatch = self.distributed()
        owners, source, machine = dispatch
        owners.update(source='emission', normal='metadata')
        label = 'boom_batch_call_1_17_186'
        site = dict(label=label, caller=1, PC=8, end_PC=13, factory=22)
        source.update(receiver_source='emission', selected='before', metadata='metadata',
                      linked_plan=dict(sites=[site], receivers=[99]))
        machine.update(source='source', selection='before')
        contract = dict(binding_label=label, host=dict(class_id=1), constant=17,
                        source_instruction=dict(method=1, pc=8))
        diagnostic = dict(canonical_symbol=label, row=42, DWORDs=[42, 3, 1, 1, 17, 186])
        entry = dict(contract=contract, callback_method=dict(UID=1), diagnostic=diagnostic)
        batch = dict(verified=True, linked=False, executed=False, execution_inferred=False,
                     actual_build='current', actual_PE='image', factories=[entry],
                     original_method_roots=[], compiler_requests=[])
        emission = dict(report(), selection='before', records=['record'], initializer_batch=batch)
        record = dict(type_id=99, contract=deepcopy(contract), methods=[dict(id=n) for n in (21, 22, 23)])
        before = dict(selection(), unprovided_diagnostic_symbols=[label, 'other'],
                      requested_method_roots=[1], exports=['boom_m1'])
        files = dict(before=before, source=deepcopy(source), emission=emission, record=record)
        after = dict(before, unprovided_diagnostic_symbols=['other'])
        files['patch'] = M.PATCH.create('before', after, read=files.__getitem__)
        for symbol in (label, 'boom_m22'):
            self.early['exported'][symbol] = obj('n')
            self.early['owners'][symbol] = [obj('n')]
        return dispatch, files

    def test_initializer_reuses_dispatch_for_exact_retirements(self):
        dispatch, files = self.initializer()
        snapshot = deepcopy(files)
        result = self.build(dispatch=dispatch, read=files.__getitem__)
        self.assertEqual(result['auxiliary_dispatch'], dict(codecs=obj('new-codec')))
        self.assertEqual(files, snapshot)
        self.assertEqual(dispatch[1], files['source'])

    def test_initializer_requires_verified_source(self):
        dispatch, files = self.initializer()
        self.assertRaisesRegex(ValueError, 'Unbound initializer dispatch', self.build, dispatch=dispatch)
        dispatch[1]['linked_plan']['receivers'] = [100]
        self.assertRaisesRegex(ValueError, 'Unbound initializer dispatch', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_different_generation(self):
        dispatch, files = self.initializer()
        files['emission']['namespace'] = 'old'
        self.assertRaisesRegex(ValueError, 'Different initializer batch', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_changed_selection(self):
        dispatch, files = self.initializer()
        for change in (dict(pending=['other']), dict(retired=['other']), dict(classes=[{}]),
                       dict(additions=dict(selected_methods={'2': {}})),
                       dict(tails=dict(requested_method_roots=[2], exports=[]))):
            with self.subTest(change=change):
                altered = dict(files, patch=dict(files['patch'], **change))
                self.assertRaisesRegex(ValueError, 'only initializer diagnostic', self.build,
                                       dispatch=dispatch, read=altered.__getitem__)

    def test_initializer_rejects_wrong_digest(self):
        dispatch, files = self.initializer()
        files['patch']['selection_sha256'] = '0' * 64
        self.assertRaisesRegex(ValueError, 'selection digest', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_duplicate_site(self):
        dispatch, files = self.initializer()
        sites = dispatch[1]['linked_plan']['sites']
        sites.append(deepcopy(sites[0]))
        files['source'] = deepcopy(dispatch[1])
        self.assertRaisesRegex(ValueError, 'Different initializer receivers', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_wrong_diagnostic_caller(self):
        dispatch, files = self.initializer()
        files['emission']['initializer_batch']['factories'][0]['diagnostic']['DWORDs'][3] += 1
        self.assertRaisesRegex(ValueError, 'Different initializer callback', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_different_factory(self):
        dispatch, files = self.initializer()
        files['record']['methods'][1]['id'] += 1
        self.assertRaisesRegex(ValueError, 'Unbound initializer site', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_initializer_rejects_wrong_export_owner(self):
        dispatch, files = self.initializer()
        self.early['exported']['boom_m22'] = obj('m')
        self.assertRaisesRegex(ValueError, 'Unbound initializer site', self.build,
                               dispatch=dispatch, read=files.__getitem__)

    def test_auxiliary_dispatch_replaces_only_the_actual_owner(self):
        dispatch = self.distributed()
        result = self.build(dispatch=dispatch)
        self.assertEqual(result['slots']['objects'][3], obj('new-codec'))
        self.assertEqual(result['auxiliary_dispatch'], {'codecs': obj('new-codec')})
        self.assertEqual(result['added'], ['methods'])
        self.assertRaisesRegex(ValueError, 'Wrong runtime predecessor', self.build)

    def test_auxiliary_dispatch_rejects_foreign_table_and_wrong_method(self):
        dispatch = self.distributed()
        owners, source, _ = dispatch
        owners['owners']['boom_batch_vtable17'] = obj('a')
        self.assertRaisesRegex(ValueError, 'Wrong auxiliary table owner', self.build, dispatch=dispatch)
        owners['owners']['boom_batch_vtable17'] = obj('codec')
        source['parts'][0]['changes'][0]['resolved_method'] = 11
        self.assertRaisesRegex(ValueError, 'Wrong auxiliary table owner', self.build, dispatch=dispatch)

    def test_auxiliary_dispatch_requires_unchanged_relocations(self):
        dispatch = self.distributed()
        dispatch[2]['all_original_prefix_relocations_equal'] = False
        self.assertRaisesRegex(ValueError, 'Incomplete dispatch', self.build, dispatch=dispatch)

    def test_auxiliary_dispatch_rejects_duplicate_receiver(self):
        dispatch = self.distributed()
        dispatch[1]['parts'][0]['changes'][0].update(new_rows=4, appended_receiver_types=[99, 99])
        dispatch[2]['added_rows'] = 2
        self.assertRaisesRegex(ValueError, 'Wrong auxiliary table owner', self.build, dispatch=dispatch)

    def test_auxiliary_dispatch_rejects_stale_or_incomplete_source(self):
        dispatch = self.distributed()
        dispatch[1]['actual_parent'] = 'older'
        self.assertRaisesRegex(ValueError, 'another build', self.build, dispatch=dispatch)
        dispatch[1]['actual_parent'] = 'current'
        dispatch[2]['tables'] = [17, 18]
        self.assertRaisesRegex(ValueError, 'table coverage', self.build, dispatch=dispatch)

    def test_auxiliary_dispatch_retains_untouched_slot_on_next_build(self):
        self.bank['objects'].insert(3, obj('codec'))
        self.history[0]['objects'].insert(3, obj('codec'))
        self.guard['objects'].insert(3, obj('codec'))
        self.bank['changed_units'].append(row('codecs', 'old-codec', 'codec'))
        self.bank['auxiliary_dispatch'] = dict(codecs=obj('codec'))
        self.slots = G.compose(self.guard, self.early['units'], required_roles=['methods', 'dispatch'],
                               additions=['methods'])
        self.assertEqual(self.build()['slots']['objects'][3], obj('codec'))
        self.bank['auxiliary_dispatch']['codecs'] = obj('other')
        self.assertRaisesRegex(ValueError, 'Installed auxiliary dispatch slot changed', self.build)

    def test_append_and_rebind_with_earlier_methods_still_present(self):
        snapshot = deepcopy(dict(early=self.early, bank=self.bank, reports=self.reports))
        result = self.build()
        self.assertEqual(result['slots']['objects'], list(map(obj, ['new-d', 'new-b', 'new-c', 'm', 'e',
                                                                     'n', 'helper'])))
        self.assertEqual(result['owners'], dict(method=obj('n'), field=obj('new-b'), previous=obj('m')))
        self.assertEqual(result['runtime'], self.early['runtime'])
        self.assertEqual(result['added'], ['methods'])
        self.assertEqual(self.early, snapshot['early'])
        self.assertEqual(self.bank, snapshot['bank'])
        self.assertEqual(self.reports, snapshot['reports'])

    def test_producer_order_does_not_set_object_order(self):
        first = self.build()
        self.reports.reverse()
        self.assertEqual(first, self.build())

    def test_history_must_reach_current_parent(self):
        self.history.clear()
        self.assertRaisesRegex(ValueError, 'guarded parent', self.build)

    def test_history_cannot_change_role(self):
        self.history[0]['changed_units'][0]['role'] = 'fields'
        self.assertRaisesRegex(ValueError, 'changed owner', self.build)

    def test_skip_an_append(self):
        self.history[0]['changed_units'].pop()
        self.assertRaisesRegex(ValueError, 'Undeclared', self.build)

    def test_swap_untouched_slots(self):
        self.history[0]['objects'][1:3] = [obj('c'), obj('b')]
        self.assertRaisesRegex(ValueError, 'Undeclared', self.build)

    def test_incomplete_bank(self):
        self.bank['changed_units'].append(row('another', 'p', 'b'))
        self.assertRaisesRegex(ValueError, 'bank slot', self.build)

    def test_different_image_or_namespace(self):
        for key in ('actual_parent', 'actual_PE', 'selection', 'namespace'):
            with self.subTest(key=key):
                before = self.reports[0][key]
                self.reports[0][key] = 'other'
                self.assertRaisesRegex(ValueError, 'different Main batch', self.build)
                self.reports[0][key] = before

    def test_unresolved_main_dependency(self):
        self.early['missing'] = ['unknown']
        self.assertRaisesRegex(ValueError, 'ownership', self.build)

    def test_changed_provisional_order(self):
        self.slots['objects'][1] = obj('wrong')
        self.assertRaisesRegex(ValueError, 'Provisional', self.build)

    def test_missing_group(self):
        self.reports.pop()
        self.assertRaisesRegex(ValueError, 'Missing runtime components: fields', self.build)

    def test_duplicate_group(self):
        self.reports.append(self.reports[1])
        self.assertRaisesRegex(ValueError, 'Duplicate', self.build)

    def test_wrong_predecessor(self):
        self.reports[1]['units'][0]['previous'] = obj('c')
        self.assertRaisesRegex(ValueError, 'Wrong runtime predecessor', self.build)

    def test_extra_code_owner(self):
        self.reports.append(report(row('extra', None, 'x')))
        self.assertRaisesRegex(ValueError, 'Unexpected new code', self.build)

    def test_unverified_pair(self):
        self.reports[1]['units'][0]['complete_COFF_equal'] = False
        self.assertRaisesRegex(ValueError, 'unqualified', self.build)

    def test_constant_pool_digest_mismatch(self):
        self.reports[0]['units'][0]['object_digest'] = obj('wrong')['digest']
        self.assertRaisesRegex(ValueError, 'Constant pool', self.build)

    def test_owner_must_match_exact_object(self):
        self.early['owners']['field'][0]['digest']['size'] += 1
        self.assertRaisesRegex(ValueError, 'Symbol owner', self.build)

    def test_late_replacement_cannot_alias_early_code(self):
        self.reports[1]['units'][0]['object'] = obj('N')
        self.assertRaises(ValueError, self.build)

    def test_reject_another_runtime(self):
        self.early['owners']['allocate'] = [obj('alternate')]
        self.assertRaisesRegex(ValueError, 'runtime binding', self.build)

    def test_runtime_import_must_have_thunk(self):
        self.early['runtime']['allocate']['prior_import']['thunk'] = 0
        self.assertRaisesRegex(ValueError, 'runtime binding', self.build)

    def test_reject_multiple_providers(self):
        self.early['owners']['allocate'].append(obj('m'))
        self.assertRaisesRegex(ValueError, 'exactly one', self.build)

    def test_reject_missing_owner_without_diagnostic(self):
        del self.early['owners']['method']
        self.assertRaisesRegex(ValueError, 'ownership coverage', self.build)

    def test_reject_incorrect_export_owner(self):
        self.early['owners']['method'] = [obj('m')]
        self.assertRaisesRegex(ValueError, 'export owner', self.build)

    def test_retained_guarded_body_has_the_same_owner(self):
        self.early['imports'].append('boom_m9')
        self.early['owners'].update(boom_m9=[obj('m')], boom_m9_body=[obj('m')])
        self.assertEqual(self.build()['owners']['boom_m9_body'], obj('m'))

    def test_retained_body_cannot_point_at_another_object(self):
        self.early['imports'].append('boom_m9')
        self.early['owners'].update(boom_m9=[obj('m')], boom_m9_body=[obj('e')])
        self.assertRaisesRegex(ValueError, 'method body owner', self.build)

    def test_unrequested_body_cannot_add_a_method(self):
        self.early['owners']['boom_m9_body'] = [obj('m')]
        self.assertRaisesRegex(ValueError, 'method body owner', self.build)

    def test_trace_rebinds_retained_initializer_and_table(self):
        self.early['owners'].update(boom_m9_body=[obj('m')], boom_batch_vtable7=[obj('b')])
        previous = list(self.early['imports'])
        result = self.build(['boom_m9_body', 'boom_batch_vtable7'])
        self.assertEqual(result['owners']['boom_m9_body'], obj('m'))
        self.assertEqual(result['owners']['boom_batch_vtable7'], obj('new-b'))
        self.assertEqual(self.early['imports'], previous)

    def test_trace_requires_every_requested_symbol(self):
        self.assertRaisesRegex(ValueError, 'ownership coverage', self.build, ['boom_class9'])

    def test_trace_does_not_admit_unrelated_names(self):
        self.early['owners'].update(boom_class9=[obj('m')], boom_class10=[obj('m')])
        self.assertRaisesRegex(ValueError, 'method body owner', self.build, ['boom_class9'])

    def test_trace_keeps_method_and_body_together(self):
        self.early['owners'].update(boom_m9=[obj('m')], boom_m9_body=[obj('e')])
        self.assertRaisesRegex(ValueError, 'method body owner', self.build, ['boom_m9', 'boom_m9_body'])
        self.early['imports'].append('boom_m9')
        self.assertRaisesRegex(ValueError, 'method body owner', self.build, ['boom_m9_body'])

    def test_trace_still_requires_one_physical_owner(self):
        self.early['owners']['boom_m9_body'] = [obj('m'), obj('e')]
        self.assertRaisesRegex(ValueError, 'one symbol owner', self.build, ['boom_m9_body'])
