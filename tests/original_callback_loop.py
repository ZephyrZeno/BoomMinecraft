"""Exercise dependency feedback and bounded precompilation under the launch protocol."""
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

import original_callback_imports as fixtures


L = fixtures.load('original-callback-loop')
R = fixtures.load('original-entry-replay')
B, C = fixtures.B, fixtures.C
require = fixtures.require


def request(uid):
    return dict(method_id=uid, class_id=1, name=f'm{uid}', descriptor='()V',
                code_sha256='a' * 64, class_sha256='b' * 64)


class Pending(ValueError):
    def __init__(self):
        self.detail = dict(owner='p/Owner', missing='p/Base')


class Fixture:
    """Expose more requests only after the preceding ordered results have arrived."""

    def __init__(self, waves):
        self.waves = iter(waves)
        self.available = {}
        self.failed = set()
        self.replay = SimpleNamespace(scheduled=self.scheduled)
        self.require = require
        self.reader = SimpleNamespace(PendingDefinition=Pending)
        self.entry = SimpleNamespace(D=SimpleNamespace(REPLAY=R))
        self.submissions = []
        self.assemblies = []

    def scheduled(self, rows):
        return [r['method_id'] for r in rows if self.available.get(r['method_id']) == r]

    def scan(self):
        wave = next(self.waves)
        if wave is None:
            raise Pending()
        ready, blocked = L._next(require, {i: request(i) for i in wave}, self.available, self.failed)
        return dict(compiler_requests=ready, prior_failures=blocked, reached=len(self.available),
                    initializers=0, classes=1, dynamic_sites=2)

    def compile(self, index, rows, last):
        ids = [r['method_id'] for r in rows]
        self.submissions.append((index, ids))
        emitted = [dict(UID=i) for i in ids if i != 4]
        failed = [dict(UID=i) for i in ids if i == 4]
        return dict(original_methods=emitted, failed_methods=failed), dict(verified=True) if emitted else None

    def extend(self, batches):
        for source, machine in batches:
            self.assemblies.append(machine)
            self.available.update((m['UID'], request(m['UID'])) for m in source['original_methods'])
            self.failed.update(m['UID'] for m in source['failed_methods'])

    def result(self, status, scans, last, *, unresolved=None):
        return dict(status=status, scans=scans, latest=last, pending_definition=unresolved)

    def run(self, *, batches=10, methods=50, compile_group=None):
        return L.drive(self, compile_group=compile_group or self.compile, max_batches=batches, max_methods=methods)


class Loop(unittest.TestCase):
    def test_callback_loop_follows_new_targets_until_no_new_method(self):
        q = Fixture([[1, 1, 2], [1, 2, 3, 4], [3, 4, 5], [1, 2, 3, 4, 5]])
        out = q.run()
        self.assertEqual(out['status'], 'no-new-code')
        self.assertEqual(q.submissions, [(0, [1, 2]), (1, [3, 4]), (2, [5])])
        self.assertEqual(out['latest']['prior_failures'], [request(4)])
        self.assertEqual(sorted(q.available), [1, 2, 3, 5])

    def test_callback_loop_exhausted_budget_preserves_next_requests(self):
        q = Fixture([[1, 2, 3], [1, 2, 3]])
        result = q.run(methods=2)
        self.assertEqual(q.submissions, [(0, [1, 2])])
        self.assertEqual(result['status'], 'budget')
        self.assertEqual(result['latest']['compiler_requests'], [request(3)])
        q = Fixture([[1, 2]])
        self.assertEqual(q.run(batches=0)['latest']['compiler_requests'], [request(1), request(2)])
        self.assertFalse(q.submissions)

    def test_callback_loop_count_and_byte_limits_apply_on_every_step(self):
        for option in (dict(MAX_REQUESTS=1), dict(MAX_REQUEST_BYTES=len(R._encoded([request(3)])))):
            with patch.multiple(R, **option):
                q = Fixture([[1, 2, 3], [1, 2, 3], [1, 2, 3], []])
                self.assertEqual(q.run()['status'], 'no-new-code')
                self.assertEqual(q.submissions, [(0, [1]), (1, [2]), (2, [3])])

    def test_callback_loop_native_failures_supply_no_objects_and_are_not_resubmitted(self):
        q = Fixture([[4], [4]])
        result = q.run()
        self.assertEqual(result['latest']['prior_failures'], [request(4)])
        self.assertEqual(q.submissions, [(0, [4])])
        self.assertFalse(q.assemblies or q.available)

    def test_callback_loop_retains_specific_missing_definition_after_partial_work(self):
        q = Fixture([[1, 2], None])
        result = q.run()
        self.assertEqual(result['status'], 'pending-definition')
        self.assertEqual(result['pending_definition']['missing'], 'p/Base')
        self.assertEqual(len(result['scans']), 1)
        self.assertIsNone(result['latest'])

    def test_callback_loop_rejects_wrong_uid_and_invented_machine(self):
        for row in [(dict(original_methods=[dict(UID=9)], failed_methods=[]), {}),
                    (dict(original_methods=[], failed_methods=[dict(UID=4)]), {})]:
            q = Fixture([[4]])
            with self.assertRaises(ValueError):
                q.run(compile_group=lambda *args: row)

    def test_callback_loop_input_identity_survives_combining_sources(self):
        original = request(1)
        items = {}
        L._merge(require, items, [original, dict(original)])
        self.assertEqual(items, {1: original})
        changed = dict(original, code_sha256='c' * 64)
        self.assertRaises(ValueError, L._merge, require, items, [changed])
        self.assertRaises(ValueError, L._next, require, items, {1: changed}, set())
        self.assertEqual(L._next(require, items, {1: original}, {1}), ([], []))

    def test_callback_loop_invalid_budgets_do_not_start_work(self):
        for args in [dict(batches=-1), dict(methods=True), dict(methods=-1), dict(batches=1.5)]:
            q = Fixture([[1]])
            with self.assertRaises(ValueError):
                q.run(**args)
            self.assertFalse(q.submissions)

    def test_callback_loop_uses_original_caller_to_recover_nonindexed_site(self):
        f = fixtures.Schedule()
        f.setUp()
        f.cache.site_for = Mock(return_value=fixtures.SITE)
        result = f.walk()
        self.assertEqual(result['virtual'][fixtures.LABEL], [1, 2])
        self.assertEqual([call.args for call in f.cache.site_for.call_args_list],
                         [(fixtures.LABEL, 1), (fixtures.LABEL, 2)])
        f.cache.site.assert_not_called()


class InvocationKinds(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_0_7_182'
        self.binding = dict(label=self.label, caller_class=0, caller_method=11, opcode=182, constant=7,
                            descriptor='()Ljava/lang/Object;', kind='array_clone', array_type=19,
                            resolved_method=None)
        self.edge = dict(kind='array-clone', member=dict(descriptor=self.binding['descriptor']), array_type=19)
        op = dict(pc=0, opcode=182, operand=dict(Constant=7))
        self.code = SimpleNamespace(IR=SimpleNamespace(stream=lambda data: [op]),
                                    _method=lambda *args: (dict(UID=11), None, dict(bytes=b'code')),
                                    _resolve=lambda *args: (self.edge, None))
        self.queue = L.Queue.__new__(L.Queue)
        self.queue.require = require
        self.queue.special, self.queue._checked = {}, {}
        self.queue.sources = SimpleNamespace(classes=[{}])
        self.queue.previous = dict(selected_methods={})
        self.queue.entry = SimpleNamespace(D=SimpleNamespace(CODE=self.code))
        self.queue.methods = {11: dict(Class=0, bindings=[self.binding], declared_slot=0, emitted_PCs=[0])}

    def test_callback_loop_clone_is_not_a_table_lookup(self):
        self.assertTrue(self.queue._special(11, self.label))
        self.assertEqual(self.queue.special[self.label]['11']['PCs'], [0])
        self.assertTrue(self.queue._special(11, self.label))

    def test_callback_loop_mismatched_array_identity_is_rejected(self):
        self.edge['array_type'] += 1
        with self.assertRaises(ValueError):
            self.queue._special(11, self.label)
        self.assertFalse(self.queue.special)

    def test_callback_loop_polymorphic_native_preserves_original_declaration(self):
        self.binding.update(kind='signature_polymorphic_native', resolved_method=100)
        self.edge.update(kind='signature-polymorphic-native', target=100)
        del self.binding['array_type']
        del self.edge['array_type']
        self.assertTrue(self.queue._special(11, self.label))
        self.assertEqual(self.queue.special[self.label]['11']['binding']['resolved_method'], 100)

    def test_callback_loop_virtual_calls_remain_subject_to_dispatch(self):
        self.binding['kind'] = 'virtual_dispatch'
        self.assertFalse(self.queue._special(11, self.label))
        self.assertFalse(self.queue.special)

    def test_callback_loop_cannot_drop_unrecognized_or_unbound_call(self):
        self.binding['kind'] = 'unknown'
        self.assertRaises(ValueError, self.queue._special, 11, self.label)
        self.queue.methods[11]['bindings'].clear()
        self.assertRaises(ValueError, self.queue._special, 11, self.label)


class DynamicObjects(unittest.TestCase):
    def setUp(self):
        self.fixture = f = fixtures.Dynamic()
        f.setUp()
        self.item = dict(fixtures.unit(1, f.label), object=dict(path='a'), canonical_object=dict(path='b'))
        self.objects = {}
        for name in ('a', 'b'):
            obj = fixtures.Object(b'\xc3' + b'\xe8\0\0\0\0' * 2,
                                  {'boom_m1': 0, 'boom_m1_body': 1}, [(2, f.label), (7, f.label)])
            obj.close = Mock()
            self.objects[name] = obj

    def inspect(self, known=()):
        f = self.fixture
        return C.dynamic_units(f.entry, f.src, dict(selected_methods={}), f.projection['methods'], {1: self.item},
                               available={}, known=set(known), open_coff=lambda ref: self.objects[ref['path']])

    def test_callback_loop_reads_both_copies_before_scheduling_dynamic_method(self):
        result = self.inspect()
        self.assertEqual(result['compiler_requests'], [dict(method_id=7)])
        self.assertEqual(len(result['sites'][self.fixture.label]['positions']), 2)
        for obj in self.objects.values():
            obj.close.assert_called_once()

    def test_callback_loop_constructor_prefetch_requires_an_original_instance_initializer(self):
        f = self.fixture
        f.impl.update(reference_kind=8, name='<init>')
        f.target_flags = 1
        result = self.inspect()
        self.assertTrue(result['sites'][f.label]['constructor'])
        self.assertEqual(result['compiler_requests'], [dict(method_id=7)])
        self.assertFalse(result['runtime_admission_complete'] or result['linked'])
        f.raw.methods[1] = dict(name='<init>', descriptor='(I)V')
        result = self.inspect()
        self.assertEqual(result['sites'][f.label]['deferred'], 'missing-constructor')
        self.assertFalse(result['compiler_requests'])

    def test_callback_loop_constructor_rejects_changed_owner_return_and_flags(self):
        f = self.fixture
        for name, desc, interface, flags in [('new', '()V', False, 1), ('<init>', '()I', False, 1),
                                              ('<init>', '()V', True, 1), ('<init>', '()V', False, 9),
                                              ('<init>', '()V', False, 0x101)]:
            f.impl.update(reference_kind=8, name=name, descriptor=desc, interface=interface)
            f.target_flags = flags
            with self.subTest(name=name, desc=desc, flags=flags), self.assertRaises(ValueError):
                self.inspect()

    def test_callback_loop_skips_existing_dynamic_factories(self):
        result = self.inspect([self.fixture.label])
        self.assertFalse(result['compiler_requests'] or result['sites'])
        for obj in self.objects.values():
            obj.close.assert_not_called()

    def test_callback_loop_rejects_wrong_secondary_relocation_and_closes_both(self):
        self.objects['b'].records.pop()
        self.assertRaises(ValueError, self.inspect)
        for obj in self.objects.values():
            obj.close.assert_called_once()

    def test_callback_loop_rejects_one_object_submitted_twice(self):
        self.item['canonical_object'] = self.item['object']
        self.assertRaises(ValueError, self.inspect)


class EntryPriority(unittest.TestCase):
    def setUp(self):
        self.mod = fixtures.load('original-callback-priority')
        self.facts = {str(i): dict(class_id=5) for i in range(1, 8)}
        self.walk = dict(method_ids=list(range(1, 8)), receiver_pruning=False, missing_ids=[],
                         direct={'2': [1], '4': [3], '3': [4], '6': [5]},
                         virtual={'site': [2], 'nested': [4]}, new_tables={'11': [], '12': []},
                         retained_tables={}, other={'boom_s8_10': [6]})
        self.additions = dict(
            selected_dispatch_sites={'site': dict(table=11), 'nested': dict(table=12)},
            selected_dispatch_tables={'11': dict(diagnostic=None, rows=[dict(target=3, error=0)],
                                                   array_target=5, array_error=0),
                                      '12': dict(diagnostic=None, rows=[dict(target=7, error=0)],
                                                  array_target=None, array_error=13)})

    def select(self):
        return self.mod.select(require, [1], self.walk, self.facts, self.additions, {5}, B._targets)

    def test_callback_loop_priority_preserves_scc_and_unavailable_array_target(self):
        result = self.select()
        self.assertEqual(result['mandatory'], [1, 2])
        self.assertEqual(result['methods'], [1, 2, 3, 4, 7])
        self.assertEqual(result['pending'], [5])
        self.assertEqual(result['sites'], ['nested', 'site'])
        self.assertEqual(self.additions['selected_dispatch_tables']['11']['array_target'], 5)

    def test_callback_loop_priority_propagates_an_unavailable_class_through_a_cycle(self):
        self.facts['4']['class_id'] = 9
        result = self.select()
        self.assertEqual(result['methods'], [1, 2])
        self.assertEqual(result['pending'], [3, 5])
        self.assertEqual(result['sites'], ['site'])

    def test_callback_loop_priority_cannot_defer_a_direct_method(self):
        self.walk['direct']['5'] = [2]
        with self.assertRaises(ValueError):
            self.select()

    def test_callback_loop_priority_refuses_incomplete_or_pruned_tables(self):
        self.walk['receiver_pruning'] = True
        with self.assertRaises(ValueError):
            self.select()
        self.walk['receiver_pruning'] = False
        self.additions['selected_dispatch_tables'].pop('12')
        with self.assertRaises(ValueError):
            self.select()
