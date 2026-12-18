"""Exercise service metadata and JRT rebasing with synthetic Class files."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

import runtime_module_provider_definition as fixture


root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'service_source', root / 'scripts/runtime-module-service-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def utf(text):
    data = text.encode('ascii')
    return b'\1' + struct.pack('>H', len(data)) + data


def module_bytes():
    entries = [utf('module-info'), b'\7\0\1', utf('jdk.example'), b'\23\0\3', utf('Module'),
               utf('api/Service'), b'\7\0\6', utf('p/Provider'), b'\7\0\10',
               utf('ModulePackages'), utf('p'), b'\24\0\13', utf('java.base'), b'\23\0\15']
    body = struct.pack('>14H', 4, 0, 0, 1, 14, 0x8000, 0, 0, 0, 0, 1, 7, 1, 9)
    return (struct.pack('>IHHH', 0xcafebabe, 0, 65, len(entries)+1) + b''.join(entries)
            + struct.pack('>8HI', 0x8000, 2, 0, 0, 0, 0, 2, 5, len(body)) + body
            + struct.pack('>HIHH', 10, 4, 1, 12))


def subclass(name, parent, access, constructor):
    entries = [utf(name), b'\7\0\1', utf(parent), b'\7\0\3', utf('<init>'), utf('()V'),
               utf('Code'), b'\14\0\5\0\6', b'\12\0\4\0\10']
    code = bytes.fromhex('2a b70009 b1')
    body = struct.pack('>HHI', 1, 1, len(code)) + code + bytes(4)
    return (struct.pack('>IHHH', 0xcafebabe, 0, 65, len(entries)+1) + b''.join(entries)
            + struct.pack('>11HI', access, 2, 4, 0, 0, 1, constructor, 5, 6, 1, 7, len(body))
            + body + bytes(2))


class ServiceBatch(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='jrt-service-')
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.module = self.folder / 'module-info.class'
        self.module.write_bytes(module_bytes())
        self.descriptor = M.MODULE.M.descriptor(self.module)
        raw = fixture.classfile('java/lang/Object')
        item = fixture.item(0, 0, 'java/lang/Object', raw, 0)
        packed = struct.pack('<4I3Q', 0, 0, len(raw), 1, item['FNV64'], 0, 0)
        book = dict(Source_only=True, Source_epoch=7, type_capacity=3, row_count=1, classes=[item],
                    coverage=[0, 0, 0], original_classes_defined=False)
        row = dict(class_id=0, name=item['name'], defining_loader=0, module=0, policy=0,
                   original_Class_SHA256=item['original_sha256'], definition_state_initialized=False,
                   dependency_first=0, dependency_count=0, dependencies=[], matcher_index=0)
        definition = dict(Source_epoch=7, type_capacity=3, name_capacity=3, loader_count=3,
                          bootstrap_root_ClassID=0, rows=[row], dependencies=[])
        archive = dict(Source_epoch=7, rows=[dict(class_id=0, definition_index=0, matcher_index=0)])
        self.args = definition, book, packed, raw, archive
        self.parent = self.record(1, 'api/Service', 'java/lang/Object', 0x421, 4)
        self.provider = self.record(2, 'p/Provider', 'api/Service', 33, 1)

    def record(self, cid, name, parent, flags, ctor):
        raw = subclass(name, parent, flags, ctor)
        path = self.folder / (str(cid) + '.class')
        path.write_bytes(raw)
        loader = cid - 1
        digest = hashlib.sha256(raw).hexdigest()
        origin = dict(loader='platform' if loader else 'bootstrap',
                      source_id='jdk:jdk.example' if loader else 'jdk:java.base', sha256=digest)
        result = dict(class_id=cid, name=name, access=flags, loader=loader, module=loader,
                      original_origin=origin, original_Class=M.DIRECTORY.D.artifact(path),
                      TypeRow16=[cid, loader, 1, 0], MHRM_ClassRows64_Source=' DWORD 0,1,2,3,4,5,6,7\n',
                      original_Class_SHA256=digest, definition_policy=1 if loader else 5,
                      VM_Classfile_parent=cid-1, dependencies=[cid-1], loaded_state_seeded=False,
                      source_profile=M.MODULE.PROFILE if loader else 'original-java-base-ordinary-class-structure-v1',
                      method_execution_admitted=False)
        if loader:
            code = M.DIRECTORY.N.I.Source(raw)
            sha = hashlib.sha256(code.code(code.methods[0])['bytes']).hexdigest()
            method = dict(method_id=43, slot=0, name='<init>', descriptor='()V', access=ctor,
                          Code_present=True, compiler=dict(id=43, code_sha256=sha))
            result.update(original_method_ids=[43], methods=[method],
                          current_PD=dict(alias_owner=cid, initial_bound=0, initial_root=0,
                                          required_nonnull_factory_root=16, PD_state_modified=False),
                          runtime_module_origin=dict(profile=M.MODULE.PROFILE, class_id=cid, name=name,
                              module=1, module_name='jdk.example', source_id=origin['source_id'], loader=1,
                              original_module_info_SHA256=hashlib.sha256(self.module.read_bytes()).hexdigest(),
                              descriptor=copy.deepcopy(self.descriptor), original_Class_SHA256=digest,
                              PD_root_index=16, registered_PD_root_cells=17))
        return result

    def append(self, **options):
        return M.append(*self.args, provider=self.provider, parent=self.parent, module_info=self.module,
                        previous=options.get('previous'), retained=options.get('retained', []), epoch=8)

    def constructor(self, **changes):
        binding = self.append()['binding']
        method = self.provider['methods'][0]
        row = dict(owner=2, slot=0, method=43, modifiers=1, descriptor='()V',
                   source_sha256=self.provider['original_Class_SHA256'],
                   code_sha256=method['compiler']['code_sha256'], target_emitted=True,
                   available=True, parameters=[], noninstantiable=False)
        row.update(changes)
        selected = {str(row['method']): dict(class_id=row['owner'], name='<init>',
                                             descriptor=row['descriptor'],
                                             source_sha256=row['source_sha256'],
                                             code_sha256=row['code_sha256'])}
        update = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                      added_ready_indices=[0], pending_method_UIDs=[])
        return dict(directory=dict(records=[row]), update=update, selected=selected,
                    uids=[row['method']], binding=binding, provider=self.provider,
                    parent=self.parent, module_info=self.module)

    def test_constructor_plan_pins_original_service(self):
        request = self.constructor()
        plan = M.constructor_plan(**request)
        self.assertEqual(plan['sites'], [dict(index=0, row=request['directory']['records'][0])])
        self.assertIn('boom_m43_body', plan['symbols'])

    def test_constructor_plan_rechecks_service_binding(self):
        request = self.constructor()
        request['binding']['parent_id'] = 0
        with self.assertRaisesRegex(ValueError, 'Different service binding'):
            M.constructor_plan(**request)

    def test_constructor_plan_requires_the_service_in_the_batch(self):
        with self.assertRaisesRegex(ValueError, 'Missing service constructor'):
            M.constructor_plan(**self.constructor(method=44))

    def test_constructor_plan_rejects_consistent_but_unrelated_selection(self):
        for changed in (dict(owner=1), dict(slot=2), dict(descriptor='(I)V'), dict(modifiers=2),
                        dict(source_sha256='0'*64), dict(code_sha256='0'*64),
                        dict(noninstantiable=True), dict(parameters=[dict(kind=1)])):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'original service'):
                M.constructor_plan(**self.constructor(**changed))

    def test_constructor_plan_rejects_pending_target(self):
        request = self.constructor()
        request['update']['pending_method_UIDs'] = [43]
        with self.assertRaisesRegex(ValueError, 'pending constructor'):
            M.constructor_plan(**request)

    def test_constructor_plan_rechecks_provider_bytes(self):
        request = self.constructor()
        (self.folder / '2.class').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            M.constructor_plan(**request)

    def test_complete_append_and_root_order_without_publication(self):
        before = copy.deepcopy(self.args)
        result = self.append()
        self.assertEqual(result['binding']['constructor'], 43)
        self.assertEqual(result['bootstrap_order'], [0, 1])
        self.assertEqual([r['policy'] for r in result['definition']['rows']], [0, 5, 1])
        self.assertEqual(result['model']['rows'][0]['PD_root_index'], 16)
        self.assertFalse(result['model']['Class_defined'])
        self.assertEqual(result['archive']['Source_epoch'], 8)
        self.assertEqual(self.args, before)

    def test_qualified_parent_can_be_retained(self):
        old = M.MODULE.Q.append_definitions(*self.args[:4], [self.parent], epoch=9)
        archive = M.MODULE.Q.reindex_archive(self.args[4], self.args[0], old[0])
        self.args = (*old, archive)
        self.assertEqual(self.append()['book']['row_count'], 3)
        old[0]['rows'][1]['runtime_package'] += 1
        with self.assertRaises(ValueError):
            self.append()

    def test_unrelated_or_repeated_service_declaration(self):
        for providers in ([], ['p/Other'], ['p/Provider', 'p/Provider']):
            descriptor = copy.deepcopy(self.descriptor)
            descriptor['provides'][0]['providers'] = providers
            self.provider['runtime_module_origin']['descriptor'] = descriptor
            with self.subTest(providers=providers), self.assertRaisesRegex(ValueError, 'service declaration'):
                M.service(self.provider, self.parent, descriptor, self.read_provider())

    def read_provider(self):
        return (self.folder / '2.class').read_bytes()

    def test_module_info_mutation(self):
        self.module.write_bytes(module_bytes() + b'\0')
        with self.assertRaises(ValueError):
            self.append()

    def test_parent_bytes_mutation(self):
        (self.folder / '1.class').write_bytes(self.read_provider())
        with self.assertRaises(ValueError):
            self.append()

    def test_changed_service_identity(self):
        for key, value in [('loader', 1), ('module', 4), ('class_id', 9), ('name', 'p/Other')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.service(self.provider, dict(self.parent, **{key: value}), self.descriptor, self.read_provider())

    def test_constructor_code_must_be_original(self):
        self.provider['methods'][0]['compiler']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.append()

    def test_private_constructor_rejected(self):
        self.provider = self.record(2, 'p/Provider', 'api/Service', 33, 2)
        with self.assertRaises(ValueError):
            self.append()

    def test_unavailable_existing_directory_cannot_be_lost(self):
        with self.assertRaises(ValueError):
            self.append(previous={'rows': []})

    def test_definition_cannot_seed_a_domain_or_class(self):
        self.provider['current_PD']['initial_bound'] = 1
        with self.assertRaises(ValueError):
            self.append()

    def test_archive_position_checked_before_update(self):
        self.args[4]['rows'][0]['matcher_index'] = 2
        with self.assertRaises(ValueError):
            self.append()


if __name__ == '__main__':
    unittest.main()
