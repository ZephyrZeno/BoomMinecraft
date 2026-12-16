"""Check a missing setter reached through an existing constructor adapter."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch

import jna_reference_constructor_batch as fixtures
from lookup_field_flow_linked import load


A = load('jna-reference-accessors')
LINK = load('jna-reference-links')


class Accessors(unittest.TestCase):
    def setUp(self):
        source = self.source = fixtures.ReferenceConstructors()
        source.setUp()
        raw = source.files[1]
        raw.cls['name'] = raw.name = A.PACKAGE + '/Example'
        source.files[3].parent = source.classes[3]['superclass'] = raw.name
        raw.methods[1]['body'] = bytes.fromhex('2ab60003b1')
        raw.methods.append(dict(name='write', descriptor='()V', access=1, body=b'\xb1'))
        raw.cls['method_ids'].append(22)
        member = raw.member
        raw.member = lambda cp: (dict(owner=raw.name, name='write', descriptor='()V', interface=False)
                                 if cp == 3 else member(cp))
        self.old = source.selection
        self.label = 'boom_batch_call_1_2_182'
        self.outgoing = 'boom_batch_call_1_3_182'
        site = source.site(self.label)
        self.old['selected_dispatch_sites'][self.label] = site
        self.old['selected_dispatch_tables']['15'] = source.dispatch
        self.site = dict(site, label=self.outgoing, table=16, constant=3, resolved_method=22,
                         caller_methods=[21], descriptor='()V', dispatch=dict(site['dispatch'], resolved_index=2))
        self.table = dict(source.dispatch, id=16, resolved_method=22, rows=[dict(receiver=1, target=22, error=0)])
        source.site = {self.label: site, self.outgoing: self.site}.__getitem__
        source.table = {15: source.dispatch, 16: self.table}.__getitem__
        for slot in (0, 2):
            item = A.CODE._method(source, raw.cls, slot, {})[0]
            self.old['selected_methods'][str(item['UID'])] = self.selected(item)
        caller, _, body = A.CODE._method(source, raw.cls, 0, self.old['selected_methods'])
        op, = [ins for ins in A.CODE.IR.stream(body['bytes']) if ins['opcode'] == 182]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         actual_build='server', actual_PE='PE', actual_observation='entry',
                         target=A.CODE._method(source, raw.cls, 1, {})[0],
                         diagnostic=dict(canonical_symbol='boom_m21', row=50, DWORDs=[50, 1, 1, 21, 0, 0]),
                         failures=[dict(kind=0xb001, UID=20, PC=op['pc'])],
                         class_failure_location=dict(original=caller, operation=op, member=raw.member(2)))

    @staticmethod
    def selected(item):
        return dict(class_id=item['ClassID'], name=item['name'], descriptor=item['descriptor'],
                    source_sha256=item['origin']['sha256'], code_sha256=item['Code_SHA256'])

    def prepare(self, **kw):
        with patch.object(A.V.I, '_cache', return_value=self.source):
            return A.prepare(self.source, self.old, self.stop, **kw)

    def arguments(self):
        batch = json.loads(json.dumps(self.prepare()))
        current = deepcopy(self.old)
        for root in batch['original_method_roots']:
            current['selected_methods'][str(root['UID'])] = self.selected(root)
        current['selected_dispatch_sites'][self.outgoing] = self.site
        current['selected_dispatch_tables']['16'] = self.table
        calls = [dict(caller=21, PC=1, label=self.outgoing, table=16)]
        return self.old, current, batch, calls, None

    def test_retain_constructor_and_cover_override(self):
        old, current, batch, calls, constructors = self.arguments()
        self.assertEqual(batch['setter_ids'], [21, 40])
        self.assertFalse(batch['execution_inferred'])
        plan = LINK.plan(old, current, batch, calls, constructors)
        self.assertEqual(plan['retained_calls'], [dict(caller=20, PC=6, end_PC=9, label=self.label, table=15)])
        self.assertEqual(plan['ordinary'], [21, 40])
        self.assertEqual(plan['targets'], [21, 22, 40])
        self.assertEqual(plan['calls'], calls)

    def test_changed_constructor_location(self):
        self.stop['class_failure_location']['operation']['pc'] += 1
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_failure(self):
        self.stop['failures'].clear()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_diagnostic(self):
        self.stop['diagnostic']['DWORDs'][3] += 1
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_constructor_digest(self):
        self.old['selected_methods']['20']['code_sha256'] = 'bad'
        with self.assertRaises(ValueError):
            self.prepare()

    def test_wrong_setter_digest(self):
        self.stop['target']['Code_SHA256'] = 'bad'
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_constructor_adapter(self):
        self.old['selected_dispatch_sites'].clear()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_missing_receiver_target(self):
        self.source.dispatch['rows'][0]['target'] = 40
        with self.assertRaises(ValueError):
            self.prepare()

    def test_incompatible_override(self):
        self.source.files[3].methods[0]['descriptor'] = '()V'
        with self.assertRaises(ValueError):
            self.prepare()

    def test_no_partial_batch(self):
        with self.assertRaises(ValueError):
            self.prepare(limit=1)

    def test_retained_caller_cannot_change(self):
        args = self.arguments()
        args[1]['selected_methods']['20']['code_sha256'] = 'bad'
        with self.assertRaises(ValueError):
            LINK.plan(*args)

    def test_changed_retained_table(self):
        args = self.arguments()
        args[1]['selected_dispatch_tables']['15']['rows'].pop()
        with self.assertRaises(ValueError):
            LINK.plan(*args)

    def test_duplicate_constructor_position(self):
        args = self.arguments()
        args[2]['incoming_sites'] *= 2
        with self.assertRaises(ValueError):
            LINK.plan(*args)

    def test_changed_successor(self):
        args = self.arguments()
        args[2]['incoming_sites'][0]['end_PC'] += 1
        with self.assertRaises(ValueError):
            LINK.plan(*args)

    def test_omitted_constructor_paths(self):
        args = self.arguments()
        args[2]['incoming_sites'].clear()
        with self.assertRaises(ValueError):
            LINK.plan(*args)


if __name__ == '__main__':
    unittest.main()
