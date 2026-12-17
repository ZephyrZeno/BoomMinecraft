"""Use synthetic release methods and distinct pools to exercise sibling discovery."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = spec_from_file_location('release', Path(__file__).resolve().parents[1] / 'scripts/original-release-batch.py')
R = module_from_spec(spec)
spec.loader.exec_module(R)


class ReleaseBatch(unittest.TestCase):
    def setUp(self):
        self.classes, self.raw, self.sites, self.tables = {}, {}, {}, {}
        self.selected = {'1': dict(class_id=0, source_sha256='caller')}
        self.selection = dict(selected_methods=self.selected, selected_dispatch_sites=self.sites,
                              selected_dispatch_tables=self.tables, dispatch_rows_pruned=False)
        self.add(1, 10, 'pkg/A', 3)
        self.add(2, 20, 'pkg/B', 8)
        self.add(3, 30, 'pkg/Helper', 0)
        self.selected['30'] = dict(class_id=3, name='release', descriptor='(Lpkg/Data;)V',
                                   code_sha256=sha256(b'\xb1').hexdigest(), source_sha256='3' * 64)
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda cls: self.raw[cls['id']],
                                       lookup=lambda loader, name: next((c for c in self.classes.values()
                                           if c['name'] == name and c['origin']['loader'] == loader), None))
        target, _, _ = R.B._method(self.sources, self.classes[2], 0, self.selected)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         diagnostic=dict(canonical_symbol='boom_m20'), actual_build='same',
                         actual_PE='exe', actual_observation='observation')
        self.missing = False

    def add(self, cid, uid, name, pool):
        self.classes[cid] = dict(id=cid, name=name, method_ids=[uid], access=1,
                                 origin=dict(loader='bootstrap', sha256=str(cid) * 64))
        members = {pool: dict(owner=name, name='pointer', descriptor='()Lpkg/Data;', interface=False),
                   pool+1: dict(owner='pkg/Helper', name='release', descriptor='(Lpkg/Data;)V', interface=False)}
        method = (dict(name='close', access=1, descriptor='()V') if pool else
                  dict(name='release', access=9, descriptor='(Lpkg/Data;)V'))
        code = bytes([42, 182, 0, pool, 184, 0, pool+1, 177]) if pool else b'\xb1'
        body = dict(bytes=code, handlers=[], max_locals=1, max_stack=1)
        self.raw[cid] = SimpleNamespace(name=name, methods=[method], access=1,
                                        member=members.__getitem__, code=lambda _: body)
        if pool:
            self.sites[name] = dict(label=name, caller_class=0, class_sha256='caller', caller_methods=[1],
                                    table=cid, opcode=182, descriptor='()V', resolved_method=uid, diagnostic=None,
                                    dispatch=dict(symbolic_owner=cid, resolved_owner=cid, interface=False))
            self.tables[str(cid)] = dict(id=cid, resolved_method=uid, diagnostic=None, interface=False,
                                         rows=[dict(receiver=cid, target=uid, error=0)])

    def layer(self, sources, selection, cache, callers, interfaces, inherited):
        self.assertTrue(inherited)
        sites = [dict(caller=m['UID'], PC=1, site=m['Class'], table=50, table_selected=True,
                      groups={40: [1, 2]}, inherited=dict(resolved_method=40)) for m in callers]
        getter = dict(name='pointer', descriptor='()Lpkg/Data;', already_selected_Code=not self.missing)
        return sites, {40: (getter, {'bytes': b'code'})}

    def check(self, limit=512):
        with patch.object(R.Q.V.I, '_cache', return_value=None), patch.object(R.Q, '_dispatch_layer', self.layer):
            return R.prepare(self.sources, self.selection, self.stop, max_methods=limit)

    def test_preserve_observed_root_and_distinct_pools(self):
        batch = self.check()
        self.assertEqual(batch['direct_method_ids'], [20, 10])
        self.assertEqual([e['constant'] for e in batch['calls']], [8, 9, 3, 4])
        self.assertEqual([e['method_id'] for e in batch['compiler_requests']], [20, 10])
        self.assertEqual([e['receivers'] for e in batch['dispatch_sources']], [[1, 2], [1, 2]])
        self.assertFalse(batch['execution_inferred'])

    def test_duplicate_site_does_not_duplicate_method(self):
        self.sites['another'] = dict(self.sites['pkg/A'], label='another')
        self.assertEqual(self.check()['direct_method_ids'], [20, 10])

    def test_only_compiled_callers(self):
        self.sites['pkg/A']['caller_methods'] = [99]
        self.assertEqual(self.check()['direct_method_ids'], [20])

    def test_skip_outside_class_scope(self):
        for change in (dict(access=0x401), dict(name='other/A'), dict(origin=dict(loader='platform')),
                       dict(origin=dict(loader='bootstrap', generated=True))):
            with patch.dict(self.classes[1], change):
                self.assertEqual(self.check()['direct_method_ids'], [20])

    def test_mismatched_getter_or_helper(self):
        for index, key, value in ((3, 'name', 'other'), (4, 'owner', 'pkg/Other'),
                                  (3, 'descriptor', '()I'), (4, 'interface', True)):
            with patch.dict(self.raw[1].member(index), {key: value}):
                self.assertEqual(self.check()['direct_method_ids'], [20])

    def test_skip_extra_control_flow(self):
        for change in (dict(handlers=[{}]), dict(bytes=b'\xb1')):
            with patch.dict(self.raw[1].code(None), change):
                self.assertEqual(self.check()['direct_method_ids'], [20])

    def test_reject_stale_receiver(self):
        self.tables['1']['rows'][0]['target'] = 20
        self.assertRaises(ValueError, self.check)

    def test_reject_missing_or_pruned_evidence(self):
        with patch.dict(self.selection, dispatch_rows_pruned=True):
            self.assertRaises(ValueError, self.check)
        self.sites['pkg/B']['class_sha256'] = 'wrong'
        self.assertRaises(ValueError, self.check)

    def test_reject_wrong_stop_or_body(self):
        with patch.dict(self.stop['diagnostic'], canonical_symbol='boom_m10'):
            self.assertRaises(ValueError, self.check)
        self.raw[2].code(None)['bytes'] = b'\xb1'
        self.assertRaises(ValueError, self.check)

    def test_no_unresolved_getters(self):
        self.missing = True
        self.assertRaises(ValueError, self.check)

    def test_refuse_incomplete_batch(self):
        self.assertRaises(ValueError, self.check, 1)

    def test_no_uncompiled_release_helper(self):
        del self.selected['30']
        self.assertRaises(ValueError, self.check)


if __name__ == '__main__':
    unittest.main()
