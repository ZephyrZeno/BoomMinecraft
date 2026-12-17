"""Offline replay of the Java 21 NIO volume wrapper and compact result layouts."""
from pathlib import Path
from types import SimpleNamespace
import copy
import importlib.util
import unittest


source = Path(__file__).resolve().parents[1]/'scripts/windows-volume-info-source.py'
spec = importlib.util.spec_from_file_location('test_volume_info_source', source)
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class Wrapper:
    def __init__(self, query):
        _, name, result = query
        desc, native = F.descriptors(result)
        self.method = dict(name=name, descriptor=desc, access=8)
        self.members = {
            1: dict(owner=result, name='<init>', descriptor='()V', interface=False),
            2: dict(owner='sun/nio/fs/NativeBuffer', name='address', descriptor='()J', interface=False),
            3: dict(owner=F.OWNER, name=name+'0', descriptor=native, interface=False),
        }
        self.body = bytes.fromhex('b70001 4d 2b b60002 2c b80003 2c b0' if result else '2b b60002 b80003 ac')

    def code(self, method):
        return dict(bytes=self.body)

    def member(self, cp):
        return self.members[cp]


class Wrappers(unittest.TestCase):
    def test_call_and_address_are_distinct(self):
        for query in F.QUERIES:
            with self.subTest(query=query):
                raw = Wrapper(query)
                site, digest = F.call_site(raw, raw.method, query)
                self.assertEqual((site['address_PC'], site['PC']), (5, 9) if query[2] else (1, 4))
                self.assertEqual(site['target'], raw.members[3])
                self.assertEqual(len(digest), 64)

    def test_different_disk_methods_are_not_interchangeable(self):
        raw = Wrapper(F.QUERIES[2])
        raw.members[3]['name'] = 'GetDiskFreeSpace0'
        with self.assertRaises(ValueError):
            F.call_site(raw, raw.method, F.QUERIES[2])

    def test_wrong_result_local_or_address_is_rejected(self):
        query = F.QUERIES[0]
        for index, change in [(1, {'owner': F.DISK}), (2, {'name': 'length'}),
                              (3, {'interface': True}), (3, {'descriptor': '(J)V'})]:
            raw = Wrapper(query)
            raw.members[index].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                F.call_site(raw, raw.method, query)
        raw = Wrapper(query)
        raw.body = raw.body.replace(b'\x2c', b'\x2b')
        with self.assertRaises(ValueError):
            F.call_site(raw, raw.method, query)

    def test_duplicate_or_missing_calls(self):
        for body in (b'\xb1', Wrapper(F.QUERIES[1]).body*2):
            raw = Wrapper(F.QUERIES[1])
            raw.body = body
            with self.assertRaises(ValueError):
                F.call_site(raw, raw.method, F.QUERIES[1])


def result_class(owner):
    cls = dict(name=owner, id=48, origin=dict(sha256='1'*64))
    raw = SimpleNamespace(name=owner, parent='java/lang/Object', fields=[])
    refs, size = (2, 24) if owner == F.VOLUME else (0, 32)
    candidate = {'class': 48, 'reference_prefix': refs, 'payload_bytes': size, 'fields': []}
    offsets = [0, 8, 16, 20] if owner == F.VOLUME else [0, 8, 16, 24]
    for i, (_, name, desc) in enumerate(F.FIELDS[owner]):
        field = dict(name=name, descriptor=desc, access=2)
        raw.fields.append(field)
        candidate['fields'].append(dict(member=dict(field, owner=48, index=i), offset=offsets[i],
                                        reference=i < refs, storage_bytes=4 if desc == 'I' else 8))
    layout = dict(name=owner, class_id=48, defining_loader='bootstrap', diagnostic=None,
                  source_sha256='1'*64, candidate=candidate)
    return cls, raw, layout


class Layouts(unittest.TestCase):
    def test_all_field_offsets(self):
        for owner, expected in [(F.VOLUME, [0, 8, 16, 20]), (F.DISK, [0, 8, 16, 24])]:
            result = F.checked_layout(*result_class(owner))
            self.assertEqual(list(result['offsets'].values()), expected)

    def test_renamed_or_missing_field(self):
        cls, raw, layout = result_class(F.VOLUME)
        raw.fields[0]['name'] = 'volumeLabel'
        with self.assertRaises(ValueError):
            F.checked_layout(cls, raw, layout)
        cls, raw, layout = result_class(F.DISK)
        raw.fields.pop()
        layout['candidate']['fields'].pop()
        with self.assertRaises(ValueError):
            F.checked_layout(cls, raw, layout)

    def test_malformed_packing_and_provenance(self):
        cls, raw, layout = result_class(F.VOLUME)
        for key, value in [('payload_bytes', 32), ('reference_prefix', 1)]:
            invalid = copy.deepcopy(layout)
            invalid['candidate'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.checked_layout(cls, raw, invalid)
        for key, value in [('class_id', 49), ('source_sha256', '2'*64), ('defining_loader', 'app')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                F.checked_layout(cls, raw, dict(layout, **{key: value}))
        layout['candidate']['fields'][3]['offset'] = 16
        with self.assertRaises(ValueError):
            F.checked_layout(cls, raw, layout)

    def test_duplicate_instance_field(self):
        cls, raw, layout = result_class(F.DISK)
        raw.fields.append(raw.fields[0])
        with self.assertRaises(ValueError):
            F.checked_layout(cls, raw, layout)


if __name__ == '__main__':
    unittest.main()
