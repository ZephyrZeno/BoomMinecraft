"""Exercise automatic grouping across real and inherited virtual receiver rows."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / ('original-' + name + '.py')
    spec = spec_from_file_location(name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('empty-override-batch')
AUTO = load('entry-auto-batch')


class EmptyOverrides(unittest.TestCase):
    def setUp(self):
        self.classes = [None]
        self.raw = {}
        for cid, uid in [(1, 30), (2, 20), (3, 10)]:
            name = 'p/Base' if cid == 1 else f'p/Sub{cid}'
            origin = dict(source_id='app.jar', loader='vanilla-application', sha256=str(cid) * 64)
            self.classes.append(dict(id=cid, name=name, access=1, origin=origin, method_ids=[uid]))
            method = dict(name='define', descriptor='(I)V', access=4,
                          code=dict(bytes=bytes([177]), handlers=[], max_stack=0, max_locals=2))
            self.raw[cid] = SimpleNamespace(name=name, access=1, methods=[method], code=lambda m: m['code'])
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda cls: self.raw[cls['id']])
        self.label = 'boom_batch_call_6_12_182'
        self.site = dict(label=self.label, caller_class=6, constant=12, caller_methods=[77], table=8,
                         class_sha256='f' * 64, diagnostic=None, descriptor='(I)V', opcode=182,
                         resolved_method=30, dispatch=dict(symbolic_owner=1, receiver_constraint=1,
                                                           resolved_owner=1, resolved_index=0, interface=False))
        self.table = dict(id=8, resolved_method=30, diagnostic=None, interface=False,
                          rows=[dict(receiver=i, target=t, error=0)
                                for i, t in [(1, 30), (2, 20), (3, 10), (4, 30), (5, 20)]])
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False,
                              selected_classes=[dict(class_id=c, diagnostic=None) for c in (3, 1, 2)],
                              selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_tables={'8': self.table},
                              unprovided_diagnostic_symbols=['boom_m30', 'boom_m10', 'boom_m20'])
        self.target = B.CALLS._method(self.sources, self.classes[1], 0, {})[0]
        common = dict(verified=True, actual_PE='image', actual_build='build')
        location = dict(original=dict(UID=77, ClassID=6, origin=dict(sha256='f' * 64)),
                        operation=dict(pc=22, opcode=182, operand=dict(Constant=12)),
                        member=dict(owner='p/Base', name='define', descriptor='(I)V', interface=False))
        self.stop = dict(common, next_is_original_Java_Code_gap=True, actual_observation='entry',
                         diagnostic=dict(canonical_symbol='boom_m30'), target=self.target,
                         original_Context=dict(UID=77, PC=22), context_location=location)
        self.seed = dict(common, entry='entry', direct_method_ids=[30], source_only=True, compiled=False,
                         linked=False, executed=False, actual_graph_installed=False, execution_inferred=False,
                         dispatch_rows_pruned=False, calls=[], additional_virtual_ids=[], deferred_UIDs=[],
                         pending_interface_targets=[], original_method_roots=[
                             dict(self.target, owner='p/Base', loader='vanilla-application')])
        self.seed['compiler_requests'] = B.READERS.REPLAY.requests(self.stop, self.seed)

    def group(self, limit=512):
        data = dict(kind='bytecode', request=self.seed, stop=self.stop)
        return AUTO._group_methods(self.sources, self.selection, data, None, limit)

    def test_observed_first_and_all_receivers_preserved(self):
        before = deepcopy((self.seed, self.stop, self.selection))
        group = self.group()
        self.assertEqual(group['expansion'], 'empty-overrides')
        batch = group['request']
        self.assertEqual(batch['direct_method_ids'], [30, 10, 20])
        self.assertEqual([row['method_id'] for row in batch['compiler_requests']], [30, 10, 20])
        self.assertEqual([r['dispatch'][0]['receivers'] for r in batch['empty_overrides']],
                         [[1, 4], [3], [2, 5]])
        self.assertEqual(batch['observed_override'], 30)
        self.assertFalse(batch['execution_inferred'])
        self.assertEqual(before, (self.seed, self.stop, self.selection))

    def test_batch_limit_keeps_deterministic_prefix(self):
        self.assertIs(self.group(1)['request'], self.seed)
        self.assertEqual(self.group(2)['request']['direct_method_ids'], [30, 10])

    def test_shared_call_sites_do_not_duplicate_requests(self):
        other = 'boom_batch_call_6_14_182'
        self.selection['selected_dispatch_sites'][other] = dict(self.site, constant=14, label=other)
        batch = self.group()['request']
        self.assertEqual(batch['direct_method_ids'], [30, 10, 20])
        self.assertEqual(batch['empty_overrides'][0]['dispatch'][0]['sites'], [self.label, other])

    def test_nonempty_body_and_exception_handlers_stay_pending(self):
        self.raw[2].methods[0]['code']['bytes'] = bytes([0, 177])
        self.raw[3].methods[0]['code']['handlers'] = [dict(start=0, end=1)]
        self.assertIs(self.group()['request'], self.seed)

    def test_reject_static_synchronized_and_private_peers(self):
        for flag in (0x8, 0x20, 0x2):
            with self.subTest(flag=flag):
                self.raw[3].methods[0]['access'] = flag
                self.assertEqual(self.group()['request']['direct_method_ids'], [30, 20])

    def test_never_cross_loader_archive_or_transformation_boundaries(self):
        for changed in (dict(loader='platform'), dict(source_id='other.jar'),
                        dict(generated=True), dict(transformed=True)):
            with self.subTest(changed=changed):
                old = self.classes[3]['origin']
                self.classes[3]['origin'] = dict(old, **changed)
                self.assertEqual(self.group()['request']['direct_method_ids'], [30, 20])
                self.classes[3]['origin'] = old

    def test_requires_installed_class_and_pending_entry(self):
        self.selection['selected_classes'][0]['diagnostic'] = 7
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m20')
        self.assertIs(self.group()['request'], self.seed)

    def test_ambiguous_receivers_rejected(self):
        self.table['rows'][-1]['receiver'] = 1
        with self.assertRaisesRegex(ValueError, 'Ambiguous virtual receiver'):
            self.group()

    def test_wrong_caller_and_position_rejected(self):
        self.stop['original_Context']['PC'] = 13
        with self.assertRaisesRegex(ValueError, 'Observed virtual call'):
            self.group()

    def test_descriptor_mismatch_rejected(self):
        self.raw[3].methods[0]['descriptor'] = '()V'
        with self.assertRaisesRegex(ValueError, 'descriptor mismatch'):
            self.group()

    def test_pruned_selection_rejected(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaisesRegex(ValueError, 'complete dispatch'):
            self.group()

    def test_unrelated_invocation_or_no_matching_row_keeps_seed(self):
        self.stop['context_location']['operation']['operand']['Constant'] = 2
        self.assertIs(self.group()['request'], self.seed)
        self.stop['context_location']['operation']['operand']['Constant'] = 12
        self.table['rows'] = [row for row in self.table['rows'] if row['target'] != 30]
        self.assertIs(self.group()['request'], self.seed)
