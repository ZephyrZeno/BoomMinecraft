"""Discover callback consumers without choosing table or caller IDs in the planner."""
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from management_library import load


AUTO = load('original-callback-batch')


class CallbackBatch(unittest.TestCase):
    def setUp(self):
        self.table = dict(id=11, resolved_method=14, interface=True, diagnostic=None, assembly_unit=2,
                          rows=[], array_target=None)
        self.decl = dict(holder=9, UID=14, name='size', descriptor='()I')
        self.site = dict(label='call', table=11, caller_class=7, caller_methods=[17], constant=3, opcode=185,
                         resolved_method=14, descriptor='()I', class_sha256='host', diagnostic=None, assembly_unit=8,
                         dispatch=dict(symbolic_owner=9, receiver_constraint=9, resolved_owner=9, interface=True))
        self.tables = [self.table]
        self.sites = [self.site]
        self.extra = dict(UID=19)
        self.body = dict(UID=17, Code_SHA256='code', already_selected_Code=False)
        self.result = dict(virtual_sites=[dict(caller=17, site='call', table=11)], pending_interface_targets=[],
                           deferred_UIDs=[], original_method_roots=[self.body, self.extra], dispatch_rows_pruned=False,
                           dispatch_sources=[dict(UID=19, status='request')])

    def index(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            for name, rows in [('sites', self.sites), ('tables', self.tables)]:
                archive.writestr(name + '.jsonl', ''.join(json.dumps(row) + '\n' for row in rows))
        stream.seek(0)
        return stream

    def discover(self, selected=None):
        with patch.object(AUTO.INSTALL.DATA.A, 'checked', return_value=self.index()):
            return AUTO._sites({}, {14: self.decl}, selected or {})

    def test_empty_interface_is_distinct_from_a_reused_table(self):
        self.tables.append(dict(self.table, id=12, resolved_method=15))
        self.sites.append(dict(self.site, table=12, label='other'))
        self.assertEqual(self.discover(), {'call': self.site})
        self.assertRaises(ValueError, self.discover, {'11': self.table})

    def test_missing_or_duplicate_consumer(self):
        self.sites.clear()
        self.assertRaises(ValueError, self.discover)
        self.sites.extend([self.site, self.site])
        self.assertRaises(ValueError, self.discover)

    def test_invalid_consumer_or_table(self):
        for row, key, value in [(self.table, 'array_target', 3), (self.table, 'rows', [{}]),
                                (self.site, 'opcode', 182), (self.site, 'resolved_method', 9),
                                (self.site['dispatch'], 'symbolic_owner', 99)]:
            with self.subTest(key=key), patch.dict(row, {key: value}):
                self.assertRaises(ValueError, self.discover)

    def plan(self):
        host = dict(origin=dict(sha256='host', loader='app'), method_ids=[17])
        cls = dict(id=9)
        raw = SimpleNamespace(member=lambda cp: dict(name='size', descriptor='()I', owner='Action', interface=True))
        sources = SimpleNamespace(classes={7: host, 9: cls}, summary=dict(dispatch=dict(index={})),
                                  lookup=lambda loader, name: cls, raw=lambda c: raw)
        proof = dict(SAM_original_UID=14, SAM_original_declarations=[self.decl], interface_type_id=9)
        selection = dict(selected_methods={}, selected_dispatch_tables={})
        with (patch.object(AUTO.INSTALL.LINK.META.M, 'verify_contract'),
              patch.object(AUTO.INSTALL.LINK, 'sam_declarations', return_value=proof),
              patch.object(AUTO.INSTALL.DATA.A, 'checked', return_value=self.index()),
              patch.object(AUTO.INSTALL.DATA, '_callers', return_value={(185, 3): [(17, {}, [0], 'code')]}),
              patch.object(AUTO.BATCH.Q.B, '_method', return_value=(self.body, None, b'code')),
              patch.object(AUTO.BATCH, 'partition', return_value=self.result) as partition):
            result = AUTO.plan(sources, selection, {}, [{}, {}], extra_roots=[self.extra], max_methods=24)
        return result, partition.call_args.kwargs

    def test_shared_consumer_and_requested_implementation(self):
        result, args = self.plan()
        self.assertEqual(result, self.result)
        self.assertEqual(args['extra_roots'], [self.body, self.extra])
        self.assertEqual(args['max_methods'], 24)
        self.assertTrue(args['include_interfaces'])
        self.assertFalse(args['reuse_virtual_tables'])
        self.assertFalse(args['reuse_interface_tables'])

    def test_retained_unselected_target_and_partial_walk(self):
        with patch.dict(self.result, dispatch_sources=[dict(UID=24, status='retained')]):
            self.assertRaises(ValueError, self.plan)
        for key, value in [('pending_interface_targets', [1]), ('deferred_UIDs', [19]), ('virtual_sites', [])]:
            with self.subTest(key=key), patch.dict(self.result, {key: value}):
                self.assertRaises(ValueError, self.plan)

    def test_consumer_class_and_code_pins(self):
        with patch.dict(self.site, class_sha256='changed'):
            self.assertRaises(ValueError, self.plan)
        self.body['Code_SHA256'] = 'stale'
        self.assertRaises(ValueError, self.plan)


if __name__ == '__main__':
    unittest.main()
