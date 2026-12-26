"""Admission of complete Main batches across intervening method-only links."""
from copy import deepcopy
from hashlib import sha256
import unittest

from management_library import load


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

    def build(self, trace_symbols=()):
        return M.compose(self.bank, self.history, self.guard, self.early, self.slots, self.reports,
                         parent='current', pe='image', namespace='next', selection='patch', runtime=obj('runtime'),
                         trace_symbols=trace_symbols)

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
