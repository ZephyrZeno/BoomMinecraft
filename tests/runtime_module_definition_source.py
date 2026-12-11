"""JRT identity/admission boundary tests; no game or JVM is executed."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('runtime_module_definition_test_api', ROOT / 'scripts/runtime-module-definition-source.py')
F = load('runtime_module_definition_test_bytes', ROOT / 'tests/named_generated_class_namespace_source.py')


def module_bytes(name='jdk.example', packages=('p',)):
    entries = []
    def utf(value):
        data = value.encode()
        entries.append(b'\1' + struct.pack('>H', len(data)) + data)
        return len(entries)
    def tagged(tag, value):
        text = utf(value)
        entries.append(bytes([tag]) + struct.pack('>H', text))
        return len(entries)
    this, mod = tagged(7, 'module-info'), tagged(19, name)
    attr, attr_packages = utf('Module'), utf('ModulePackages')
    indices = [tagged(20, package) for package in packages]
    body = struct.pack('>8H', mod, 0, 0, 0, 0, 0, 0, 0)
    package_body = struct.pack('>H', len(indices)) + b''.join(struct.pack('>H', i) for i in indices)
    attributes = b''.join(struct.pack('>HI', key, len(data)) + data
        for key, data in [(attr, body), (attr_packages, package_body)])
    return b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(entries) + 1) + b''.join(entries) + \
        struct.pack('>7H', 0x8000, this, 0, 0, 0, 0, 2) + attributes


class RuntimeModuleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='runtime-module-source-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.module_path = self.directory / 'module-info.class'
        self.module_path.write_bytes(module_bytes())
        self.raw_bytes = F.class_bytes('p/Base', 'java/lang/Object', 33,
            [('h', 'Ljava/lang/Object;', 4)])
        self.source = A.M.I.Source(self.raw_bytes)
        self.sha = hashlib.sha256(self.raw_bytes).hexdigest()
        self.class_path = self.directory / 'Base.class'
        self.class_path.write_bytes(self.raw_bytes)
        self.class_ref = A.Q.load('class-define-builtin-source').artifact(self.class_path)
        origin = dict(loader='platform', source_id='jdk:jdk.example', binary_name='p.Base',
            jar_entry='jdk.example/p/Base.class', java_class_major=65, sha256=self.sha)
        self.catalogue = dict(id=1, name='p/Base', access=33, method_ids=[], origin=origin)
        image = dict(path='fixture/lib/modules', digest=dict(size=5, sha256='a' * 64))
        descriptor = A.M.descriptor(self.module_path)
        self.snapshot = dict(fingerprint='fixture-module-snapshot', input_fingerprint='fixture-input', image=image,
            modules={'jdk.example': dict(sha256=hashlib.sha256(self.module_path.read_bytes()).hexdigest(), descriptor=descriptor)},
            graph=dict(resolved={'jdk.example': dict(loader='platform')}))
        self.catalog = dict(input_fingerprint='fixture-input', module_snapshot_fingerprint='fixture-module-snapshot',
            image=copy.deepcopy(image), packages={'p': dict(module='jdk.example', loader='platform')},
            classes={'p.Base': copy.deepcopy(origin)})
        self.factory = dict(domain_count=1, scratch_cells_per_domain=16, registered_root_cells=17,
            bindings=[dict(class_id=1, domain_index=0)], groups=[dict(domain_index=0, loader='platform',
            status='normal_loader_domain_recipe', source_ids=['jdk:jdk.example'], original_class_ids=[1],
            default_null_binding_allowed=False, binding_action='materialize_nonnull_domain',
            code_source=dict(kind='runtime_module', location='jrt:/jdk.example', module='jdk.example',
                runtime_image=copy.deepcopy(image), signer_ids=[], signer_state='locked_runtime_image'))])
        self.origin_args = dict(module_info=self.module_path, module_key=dict(id=3, name='jdk.example', loader=1),
            catalog=self.catalog, snapshot=self.snapshot, factory=self.factory)
        field = dict(member=dict(owner=1, index=0, name='h', descriptor='Ljava/lang/Object;', access=4),
            offset=0, reference=True, storage_bytes=8)
        self.fields = [dict(row, constant_symbol=None) for row in self.source.fields]
        self.args = dict(type_record=dict(id=1, name='p/Base', kind=1, parent_component=0,
            source_sha256=self.sha, defining_loader='platform'), type_row=[1, 1, 1, 0],
            jcls_source=' QWORD OFFSET boom_t1\n DWORD 4294967295,0,1,3,0,33,65,0\n QWORD 0\n',
            mhrm_source=' DWORD 0,33,1,1,1,1,0,0\n QWORD 0\n DWORD 1,1,0,0\n QWORD 0\n',
            method_range=[0, 0], normal_range=[0, 0, 1, 0], normal_rows={}, names={}, payloads={}, method_facts=[],
            canonical_name='p/Base', state=dict(source_sha256=self.sha, name='p/Base', access=33, fields=[], initializer=None),
            layout=dict(class_id=1, name='p/Base', source_sha256=self.sha, defining_loader='platform',
                candidate=dict(payload_bytes=8, reference_prefix=1, fields=[field])),
            runtime=dict(type_id=1, kind=0, payload_bytes=8, reference_prefix=1),
            direct_dependencies=[0], alias_owner=1, initial_bound=0)

    def profile(self):
        return A.origin_profile(self.catalogue, **self.origin_args)

    def qualify(self):
        return A.qualify(self.catalogue, self.source, [], self.fields, origin=self.profile(), **self.args)

    def directories(self):
        raw = F.class_bytes('java/lang/Object', '', 33)
        sha = hashlib.sha256(raw).hexdigest()
        L = A.Q.load('named-generated-class-loading-source')
        item = dict(class_id=0, loader=0, name='java/lang/Object', source_id='jdk:java.base',
            length=len(raw), FNV64=L.B.fnv64(raw), original_sha256=sha, offset=0)
        book = dict(Source_only=True, Source_epoch=10, type_capacity=2, row_count=1,
            classes=[item], coverage=[0, 0, 0], original_classes_defined=False)
        row = dict(class_id=0, name=item['name'], defining_loader=0, module=0, policy=0,
            original_Class_SHA256=sha, definition_state_initialized=False,
            dependency_first=0, dependency_count=0, dependencies=[], matcher_index=0)
        definition = dict(Source_epoch=10, type_capacity=2, name_capacity=2, loader_count=3,
            bootstrap_root_ClassID=0, rows=[row], dependencies=[])
        packed = struct.pack('<4I3Q', 0, 0, len(raw), 1, item['FNV64'], 0, 0)
        record = self.qualify()
        record['original_Class'] = self.class_ref
        return definition, book, packed, raw, [record]

    def test_complete_platform_profile_keeps_definition_and_execution_distinct(self):
        before = copy.deepcopy((self.catalog, self.snapshot, self.factory, self.args))
        profile, record = self.profile(), self.qualify()
        self.assertEqual((profile['loader'], profile['module'], profile['PD_root_index']), (1, 3, 16))
        self.assertEqual(record['definition_policy'], 1)
        for key in ['Class_defined', 'loaded_state_seeded', 'method_execution_admitted',
                    'class_initialization_requested', 'instance_allocation_admitted']:
            self.assertIs(record[key], False)
        self.assertEqual(before, (self.catalog, self.snapshot, self.factory, self.args))
        self.assertTrue(record['metadata_Source_inverse']['whole_original_function_inverse'])

    def test_non_jrt_generated_transformed_or_other_loader_is_rejected(self):
        for update in [dict(loader='bootstrap'), dict(loader='vanilla-application'), dict(loader=None),
            dict(source_id=None), dict(source_id='library:example'), dict(generated=True), dict(transformed=True)]:
            with self.subTest(update=update):
                saved = copy.deepcopy(self.catalogue['origin'])
                self.catalogue['origin'].update(update)
                with self.assertRaises(ValueError): self.profile()
                self.catalogue['origin'] = saved

    def test_locked_class_identity_cannot_be_substituted(self):
        for key, value in [('jar_entry', 'jdk.example/../other.class'), ('java_class_major', 64),
                           ('binary_name', 'p.Other'), ('sha256', '0' * 64)]:
            saved = self.catalogue['origin'][key]
            self.catalogue['origin'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.profile()
            self.catalogue['origin'][key] = saved

    def test_runtime_image_snapshot_and_resolution_are_bound(self):
        for target, key, value in [(self.catalog, 'input_fingerprint', 'other'),
            (self.catalog, 'module_snapshot_fingerprint', 'other'),
            (self.catalog['image']['digest'], 'sha256', '0' * 64),
            (self.snapshot['graph']['resolved']['jdk.example'], 'loader', 'application')]:
            saved = target[key]
            target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.profile()
            target[key] = saved

    def test_named_module_key_and_original_module_info_are_required(self):
        for key, value in [('id', 0), ('id', 128), ('id', True), ('name', 'jdk.other'), ('loader', 0)]:
            saved = self.origin_args['module_key'][key]
            self.origin_args['module_key'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError): self.profile()
            self.origin_args['module_key'][key] = saved
        self.module_path.write_bytes(module_bytes('jdk.other'))
        with self.assertRaises(ValueError): self.profile()

    def test_module_packages_and_descriptor_are_not_inferred_from_class_name(self):
        self.catalog['packages']['p']['loader'] = 'bootstrap'
        with self.assertRaises(ValueError): self.profile()
        self.catalog['packages']['p']['loader'] = 'platform'
        locked = self.snapshot['modules']['jdk.example']['descriptor']
        locked['requires'] = [dict(module='invented', flags=0, version=None)]
        with self.assertRaises(ValueError): self.profile()

    def test_pd_is_original_nonnull_jrt_recipe_not_an_application_jar(self):
        group = self.factory['groups'][0]
        for key, value in [('loader', 'bootstrap'), ('default_null_binding_allowed', True),
            ('binding_action', 'already_null'), ('source_ids', ['library:other']), ('original_class_ids', [])]:
            saved = copy.deepcopy(group[key]); group[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.profile()
            group[key] = saved
        for key, value in [('kind', 'archive'), ('location', 'file:/original.jar'),
            ('signer_ids', ['invented']), ('signer_state', 'unsigned'), ('module', 'jdk.other')]:
            saved = copy.deepcopy(group['code_source'][key]); group['code_source'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.profile()
            group['code_source'][key] = saved

    def test_pd_binding_is_unique_and_root_bank_is_exact(self):
        self.factory['bindings'].append(dict(class_id=1, domain_index=0))
        with self.assertRaises(ValueError): self.profile()
        self.factory['bindings'].pop()
        for key, value in [('registered_root_cells', 16), ('scratch_cells_per_domain', 15), ('domain_count', True)]:
            saved = self.factory[key]; self.factory[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.profile()
            self.factory[key] = saved
        self.factory['bindings'][0]['domain_index'] = 1
        with self.assertRaises(ValueError): self.profile()

    def test_hidden_bootstrap_module_or_forged_pd_alias_is_rejected(self):
        old = self.args['jcls_source']
        for before, after in [('1,3,0,33', '1,0,0,33'), ('1,3,0,33', '1,3,2,33'), ('33,65,0', '33,64,0')]:
            self.args['jcls_source'] = old.replace(before, after)
            with self.subTest(after=after), self.assertRaises(ValueError): self.qualify()
        self.args['jcls_source'] = old
        for key, value in [('alias_owner', 0), ('initial_bound', 1)]:
            saved = self.args[key]; self.args[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.qualify()
            self.args[key] = saved

    def test_layout_state_fields_and_actual_type_join_are_checked(self):
        for target, key, value in [(self.args['runtime'], 'payload_bytes', 16),
            (self.args['runtime'], 'reference_prefix', 0), (self.args['type_record'], 'defining_loader', 'bootstrap'),
            (self.args['layout']['candidate'], 'fields', []), (self.args, 'direct_dependencies', [1]),
            (self.args['state'], 'initializer', {}), (self.args['state'], 'source_sha256', '0' * 64)]:
            saved = copy.deepcopy(target[key]); target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): self.qualify()
            target[key] = saved

    def test_append_preserves_old_bytes_policy_and_both_directory_orders(self):
        values = self.directories(); before = copy.deepcopy(values)
        dm, bm, rows, blob = A.append_definitions(*values, epoch=11)
        self.assertEqual(values, before)
        self.assertEqual(dm['Source_epoch'], bm['Source_epoch'])
        self.assertEqual(dm['rows'][0], values[0]['rows'][0])
        self.assertEqual((dm['rows'][1]['policy'], dm['rows'][1]['module']), (1, 3))
        self.assertFalse(dm['rows'][1]['definition_state_initialized'])
        self.assertEqual([row['loader'] for row in bm['classes']], [0, 1])
        self.assertEqual(blob[:len(values[3])], values[3])
        self.assertEqual(len(rows), 80)
        self.assertEqual(dm['rows'][1]['dependencies'], [0])

    def test_append_rejects_stale_epoch_changed_bytes_or_missing_bootstrap_policy(self):
        values = self.directories()
        with self.assertRaises(ValueError): A.append_definitions(*values, epoch=10)
        self.class_path.write_bytes(self.raw_bytes + b'\0')
        with self.assertRaises(ValueError): A.append_definitions(*values, epoch=11)
        self.class_path.write_bytes(self.raw_bytes)
        values[0]['rows'][0]['policy'] = 4
        with self.assertRaises(ValueError): A.append_definitions(*values, epoch=11)

    def test_append_rejects_application_parent_and_duplicate_class(self):
        values = self.directories()
        values[0]['rows'][0]['defining_loader'] = values[1]['classes'][0]['loader'] = 1
        packed = bytearray(values[2]); struct.pack_into('<I', packed, 4, 1)
        values = (values[0], values[1], bytes(packed), values[3], values[4])
        with self.assertRaises(ValueError): A.append_definitions(*values, epoch=11)
        values = self.directories(); values[4].append(copy.deepcopy(values[4][0]))
        with self.assertRaises(ValueError): A.append_definitions(*values, epoch=11)

    def test_whole_original_fields_cannot_be_relabelled(self):
        self.fields[0]['name'] = 'invented'
        self.args['layout']['candidate']['fields'][0]['member']['name'] = 'invented'
        with self.assertRaises(ValueError): self.qualify()

    def test_definition_row_rejects_changed_module_pd_or_admission_links(self):
        good = self.qualify()
        for location, key, value in [([], 'module', 4), ([], 'definition_policy', 0),
            ([], 'method_execution_admitted', True), ([], 'loaded_state_seeded', True),
            (['current_PD'], 'initial_bound', 1), (['current_PD'], 'required_nonnull_factory_root', 0),
            (['runtime_module_origin'], 'class_id', 0), (['runtime_module_origin'], 'original_Class_SHA256', '0' * 64)]:
            record = copy.deepcopy(good); target = record
            for component in location: target = target[component]
            target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                A.definition_row(record, matcher_index=0, dependency_first=0)

    def test_bootstrap_and_platform_append_share_exactly_one_new_epoch(self):
        values = self.directories()
        values[0]['type_capacity'] = values[1]['type_capacity'] = 3
        catalogue = copy.deepcopy(self.catalogue); catalogue['id'] = 2
        catalogue['origin'].update(loader='bootstrap', source_id='jdk:java.base')
        args = copy.deepcopy(self.args)
        args['type_record'].update(id=2, defining_loader='bootstrap')
        args.update(type_row=[1, 0, 1, 0], alias_owner=2, initial_bound=1, nonnull_PD_binding=False)
        args['jcls_source'] = ' QWORD OFFSET boom_t2\n DWORD 4294967295,0,0,0,1,33,65,0\n QWORD 0\n'
        args['mhrm_source'] = ' DWORD 0,33,0,1,2,1,0,0\n QWORD 0\n DWORD 1,1,0,0\n QWORD 0\n'
        args['layout'].update(class_id=2, defining_loader='bootstrap')
        args['layout']['candidate']['fields'][0]['member']['owner'] = 2
        args['runtime']['type_id'] = 2
        boot = A.Q.qualify(catalogue, self.source, [], self.fields, **args)
        boot['original_Class'] = self.class_ref
        dm, bm, rows, blob = A.append_definitions(*values, epoch=11, bootstrap_records=[boot])
        self.assertEqual([row['class_id'] for row in dm['rows']], [0, 1, 2])
        self.assertEqual([row['policy'] for row in dm['rows']], [0, 1, 5])
        self.assertEqual((dm['Source_epoch'], bm['Source_epoch']), (11, 11))
        self.assertEqual([row['loader'] for row in bm['classes']], [0, 0, 1])
        self.assertTrue(blob.startswith(values[3]))
        for row in dm['rows']:
            self.assertEqual(bm['classes'][row['matcher_index']]['class_id'], row['class_id'])


if __name__ == '__main__':
    unittest.main()
