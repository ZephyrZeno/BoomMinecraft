"""Check retained interface receivers against real generated Class bytes."""
import copy
import hashlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from normal_lambda_long_supplier_source import F, contract


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-dispatch-expanded-source.py'
spec = importlib.util.spec_from_file_location('test_original_interface_dispatch', path)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class InterfaceDispatchTests(unittest.TestCase):
    def setUp(self):
        self.owner = dict(id=2, name=F.SUPPLIER, origin=dict(sha256='d' * 64), method_ids=[6])
        self.child = dict(id=3, name='p/Derived', origin=dict(sha256='c' * 64))
        self.member = dict(name='get', descriptor='()Ljava/lang/Object;', access=0x401)
        self.interface = SimpleNamespace(access=0x601, methods=[self.member], code=lambda method: None)
        self.ref = dict(self.member, interface=True)
        self.caller = SimpleNamespace(member=lambda index: self.ref if index == 11 else dict(self.ref, name='other'))
        self.sources = SimpleNamespace(
            classes={1: dict(id=1), 2: self.owner, 3: self.child},
            types={2: dict(ancestors=[]), 3: dict(ancestors=[2]), 4: dict(ancestors=[])},
            raw=lambda cls: self.caller if cls['id'] == 1 else self.interface,
            lookup=lambda loader, name: {F.SUPPLIER: self.owner, 'p/Derived': self.child}.get(name))
        self.dispatch = dict(resolved_owner=2, resolved_index=0, interface=True)
        self.site = dict(table=7, opcode=185, resolved_method=6, constant=11, caller_class=1, dispatch=self.dispatch)
        self.sites = {'call': self.site}
        self.table = dict(id=7, interface=True, resolved_method=6, diagnostic=None,
                          rows=[dict(receiver=4, target=None, error=14)])
        self.files = {}
        self.direct = self.receiver(5, 20, self.owner)
        self.indirect = self.receiver(6, 23, self.child)
        self.records = [self.direct, self.indirect]
        reader = patch.object(D.T.A, 'checked', side_effect=lambda ref: SimpleNamespace(
            read_bytes=lambda: self.files[ref['path']]))
        self.reader = reader.start()
        self.addCleanup(reader.stop)

    def receiver(self, cid, uid, declared):
        plan = contract()
        plan['generated_name'] += str(cid)
        blob = F.generated_class(plan)
        if declared != self.owner:
            # Substitute the complete Class name constant, including its UTF-8 length.
            old, new = F.SUPPLIER.encode(), declared['name'].encode()
            blob = blob.replace(len(old).to_bytes(2, 'big') + old, len(new).to_bytes(2, 'big') + new)
        raw = D.T.C.I.Source(blob)
        sam = raw.methods[-1]
        code = raw.code(sam)['bytes']
        sha = hashlib.sha256(blob).hexdigest()
        name = f'{cid}.class'
        self.files[name] = blob
        plan['interface'] = dict(class_id=declared['id'], name=declared['name'],
                                 source_sha256=declared['origin']['sha256'])
        method = dict(id=uid, name=sam['name'], descriptor=sam['descriptor'], access=sam['access'],
                      class_id=cid, code_length=len(code), code_sha256=hashlib.sha256(code).hexdigest(),
                      original=False)
        typ = dict(id=cid, name=raw.name, defining_loader='app', source_sha256=sha,
                   kind=1, ancestors=sorted({2, declared['id']}))
        return dict(type_id=cid, class_id=cid, type=typ, methods=[method], contract=plan,
                    class_file=dict(path=name, digest=dict(sha256=sha)), class_mirror=dict(type_id=cid))

    def expand(self):
        return D.interface_extension(self.sources, self.table, self.sites, self.records)

    def test_direct_and_indirect_receivers_leave_errors_in_place(self):
        before = copy.deepcopy(self.table)
        self.records.append(dict(type_id=7, type=dict(ancestors=[4])))
        rows, refs = self.expand()
        self.assertEqual(self.table, before)
        self.assertEqual(rows, [dict(receiver=5, target=20, error=0), dict(receiver=6, target=23, error=0)])
        self.assertEqual([ref['path'] for ref in refs], ['5.class', '6.class'])
        self.assertEqual(self.reader.call_count, 2)

    def test_caller_and_abstract_declaration_must_agree(self):
        for row, key, bad in ((self.site, 'constant', 99), (self.ref, 'name', 'other'),
                              (self.ref, 'interface', False), (self.site, 'opcode', 182),
                              (self.table, 'resolved_method', 17), (self.dispatch, 'resolved_index', -1),
                              (self.site, 'resolved_method', 22), (self.member, 'access', 1)):
            with self.subTest(key=key), patch.dict(row, {key: bad}), self.assertRaises(ValueError):
                self.expand()

    def test_another_caller_cannot_change_the_method(self):
        self.sites['second'] = dict(self.site, dispatch=dict(self.dispatch, resolved_owner=3))
        with self.assertRaises(ValueError):
            self.expand()

    def test_default_method_table_without_new_receivers_is_unchanged(self):
        self.member['access'] = 1
        self.interface.code = lambda member: dict(bytes=b'\x01\xb0')
        self.records = [dict(type_id=5, type=dict(ancestors=[4]))]
        original = copy.deepcopy(self.table)
        self.assertEqual(self.expand(), ([], []))
        self.assertEqual(self.table, original)
        self.reader.assert_not_called()

    def test_matching_receiver_cannot_turn_a_default_method_into_a_sam(self):
        self.member['access'] = 1
        self.interface.code = lambda member: dict(bytes=b'\x01\xb0')
        with self.assertRaisesRegex(ValueError, 'default-method'):
            self.expand()

    def test_loader_and_interface_ancestry_are_checked(self):
        for row, key, bad in ((self.indirect['type'], 'ancestors', [3]),
                              (self.sources.types[3], 'ancestors', []),
                              (self.direct['contract']['interface'], 'source_sha256', 'e' * 64),
                              (self.indirect['contract'], 'sam_descriptor', '()I')):
            with patch.dict(row, {key: bad}), self.assertRaises(ValueError):
                self.expand()
        self.sources.lookup = lambda loader, name: self.owner
        with self.assertRaises(ValueError):
            self.expand()

    def test_class_file_and_method_identity(self):
        target = self.indirect['methods'][0]
        for key, bad in (('access', 0x9), ('original', True), ('id', 20), ('code_length', 0),
                         ('code_sha256', 'a' * 64), ('class_id', 5), ('name', 'unrelated')):
            with self.subTest(key=key), patch.dict(target, {key: bad}), self.assertRaises(ValueError):
                self.expand()
        for key, bad in (('id', 8), ('source_sha256', 'a' * 64), ('name', 'x/Other')):
            with patch.dict(self.direct['type'], {key: bad}), self.assertRaises(ValueError):
                self.expand()
        self.files['6.class'] = self.files['5.class']
        with self.assertRaises(ValueError):
            self.expand()

    def test_no_reordering_duplicates_or_unresolved_receivers(self):
        with patch.dict(self.indirect, methods=self.indirect['methods'] * 2), self.assertRaises(ValueError):
            self.expand()
        self.records.reverse()
        with self.assertRaises(ValueError):
            self.expand()
        self.records = [dict(type_id=5, type=dict(ancestors=[2]))]
        with self.assertRaises(ValueError):
            self.expand()


if __name__ == '__main__':
    unittest.main()
