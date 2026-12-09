"""Raw Classfile metadata fixtures; these are not game execution tests."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('named_namespace_test_api', ROOT / 'scripts/named-generated-class-namespace-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def class_bytes(name, parent, access, fields=(), methods=(), interfaces=()):
    entries, indices = [], {}
    def utf(value):
        raw = value.encode('utf-8')
        key = ('utf', value)
        if key not in indices:
            indices[key] = len(entries) + 1
            entries.append(b'\1' + struct.pack('>H', len(raw)) + raw)
        return indices[key]
    def cls(value):
        key = ('class', value)
        if key not in indices:
            text = utf(value)
            indices[key] = len(entries) + 1
            entries.append(b'\7' + struct.pack('>H', text))
        return indices[key]
    this, super_ = cls(name), cls(parent) if parent else 0
    itfs = [cls(value) for value in interfaces]
    encoded_fields = [struct.pack('>4H', flags, utf(field), utf(desc), 0) for field, desc, flags in fields]
    encoded_methods = []
    for method, flags in methods:
        mname, desc, attribute = utf(method), utf('()V'), utf('Code')
        code = struct.pack('>HHI', 0, 0 if flags & 8 else 1, 1) + b'\xb1\0\0\0\0'
        encoded_methods.append(struct.pack('>5HI', flags, mname, desc, 1, attribute, len(code)) + code)
    return (b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(entries) + 1) + b''.join(entries) +
            struct.pack('>4H', access, this, super_, len(itfs)) + b''.join(struct.pack('>H', i) for i in itfs) +
            struct.pack('>H', len(fields)) + b''.join(encoded_fields) + struct.pack('>H', len(methods)) +
            b''.join(encoded_methods) + b'\0\0')


class NamedNamespaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        def source(name, blob):
            path = Path(self.temp.name) / name
            path.write_bytes(blob)
            return dict(path=str(path), digest=dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest()))
        declarations = [('java/lang/Object', '', 0x21, []),
                        ('p/Base', 'java/lang/Object', 0x21, [('h', 'Ljava/lang/Object;', 4)]),
                        ('p/I', 'java/lang/Object', 0x601, [])]
        originals, classes = [], []
        for cid, (name, parent, flags, fields) in enumerate(declarations):
            ref = source(str(cid) + '.class', class_bytes(name, parent, flags, fields))
            originals.append(dict(runtime_type_id=cid, class_file=ref))
            classes.append(dict(id=cid, name=name, origin=dict(loader='bootstrap', sha256=ref['digest']['sha256'])))
        inherited = dict(member=dict(owner=1, index=0, name='h', descriptor='Ljava/lang/Object;', access=4),
                         offset=0, reference=True, storage_bytes=8)
        layout = dict(class_id=1, source_sha256=classes[1]['origin']['sha256'],
                      candidate=dict(class_=1, payload_bytes=8, reference_prefix=1, fields=[inherited]))
        layout['candidate']['class'] = layout['candidate'].pop('class_')
        old = dict(slots=[dict(type_id=3, methods=[dict(id=10)], static_field=dict(id=20))],
                   all_normal_additions=[], templates=[dict(index=0)], definition_capacity=1,
                   definition_type_base=3, type_capacity=4, method_capacity=11, field_capacity=21,
                   runtime_rows=4, name_units=1)
        old['all_slots'] = copy.deepcopy(old['slots'])
        ref = source('generated.class', class_bytes('p/Generated', 'p/Base', 0x31,
            [('m0', 'Ljava/lang/reflect/Method;', 0x1a), ('m1', 'I', 0x0a)],
            [('<init>', 1), ('run', 1), ('<clinit>', 8)], ['p/I']))
        raw = API.I.Source(Path(ref['path']).read_bytes())
        sha = hashlib.sha256(b'\xb1').hexdigest()
        template = dict(schema=1, symbolic_decode_complete=True, key='fixture-key',
            provenance=dict(hidden=False, definition_flags=0, class_data_present=False, loader='bootstrap', module='65:jdk.proxy1'),
            input=dict(class_file=ref), name=raw.name, superclass=raw.parent, interfaces=raw.interfaces,
            access=raw.access, major=65,
            fields=[dict(field, ordinal=i) for i, field in enumerate(raw.fields)],
            methods=[dict(method, ordinal=i, code_sha256=sha) for i, method in enumerate(raw.methods)])
        definition = dict(runtime_type_id=4, logical_class_id=4, template='fixture-key', key='definition-key',
            loader='bootstrap', class_data_present=False, methods=[11, 12, 13], fields=[21, 22])
        emission = dict(bytecode_type_verified=True, assembly_emitted=True, runtime_admission_complete=False,
            template_key='fixture-key', runtime_type_id=4, definition=definition,
            methods=[dict(method, ordinal=i, method_uid=11+i, original_code_sha256=sha) for i, method in enumerate(raw.methods)],
            pending_provider_methods=[])
        capture = dict(verified=True, ClassLoader_NULL=True, bootstrap_loader_key=0, Context_kind=0,
            pending_clear=True, Context_or_Java_or_code_writes=False, class_name=dict(text='p.Generated'), expected_Classfile=ref)
        module = dict(loader_id=0, module_id=65, canonical_Module=1, name='jdk.proxy1',
                      publication_retained_at_next_failure=True, owned_buffers=0)
        self.args = [old, template, emission, capture, module, originals, layout, classes]
        self.sources = dict(fixture=ref)

    def reserve(self):
        return API.reserve(*self.args, source_refs=self.sources)

    def test_complete_visible_named_class_has_separate_ledger(self):
        old = copy.deepcopy(self.args[0])
        ns = self.reserve()
        row, = ns['named_additions']
        self.assertEqual((ns['type_capacity'], ns['method_capacity'], ns['field_capacity']), (5, 14, 23))
        self.assertEqual((ns['new_HCD_slots'], ns['new_HCD_templates']), (0, 0))
        self.assertEqual(ns['all_slots'], old['all_slots'])
        self.assertEqual(ns['templates'], old['templates'])
        self.assertEqual(self.args[0], old)
        self.assertEqual(row['runtime_class_name'], 'p.Generated')
        self.assertEqual(row['access_domain_alias'], 4)
        self.assertEqual([m['frame_flags'] for m in row['methods']], [1, 0, 0])
        self.assertEqual(row['initializer'], 13)
        self.assertFalse(row['class_mirror']['flags'] & 2)
        self.assertEqual(row['class_mirror']['flags'], 0)
        self.assertEqual((len(row['static_fields']), len(row['own_instance_fields'])), (2, 0))
        self.assertEqual((row['layout']['payload_bytes'], row['layout']['reference_prefix']), (8, 1))
        self.assertEqual(row['type']['ancestors'], [0, 1, 2])

    def test_all_method_and_field_ordinals_are_checked(self):
        for index, key, value in [(1, 'ordinal', 0), (0, 'access', 8), (2, 'original_code_sha256', '0'*64)]:
            saved = copy.deepcopy(self.args[2])
            self.args[2]['methods'][index][key] = value
            with self.assertRaises(ValueError): self.reserve()
            self.args[2] = saved
        self.args[1]['fields'][1]['ordinal'] = 0
        with self.assertRaises(ValueError): self.reserve()

    def test_exact_compiler_identity_tail_is_required(self):
        self.args[2]['definition']['fields'][1] += 1
        with self.assertRaises(ValueError): self.reserve()

    def test_inherited_field_completeness_and_offsets_are_checked(self):
        for mutation in ('missing', 'duplicate', 'offset', 'width', 'declaration', 'prefix'):
            saved = copy.deepcopy(self.args[6])
            candidate = self.args[6]['candidate']
            if mutation == 'missing': candidate['fields'] = []
            elif mutation == 'duplicate': candidate['fields'] *= 2
            elif mutation == 'offset': candidate['fields'][0]['offset'] = 1
            elif mutation == 'width': candidate['fields'][0]['storage_bytes'] = 4
            elif mutation == 'declaration': candidate['fields'][0]['member']['access'] = 1
            else: candidate['reference_prefix'] = 0
            with self.assertRaises(ValueError, msg=mutation): self.reserve()
            self.args[6] = saved

    def test_observed_loader_name_module_and_bytes_are_checked(self):
        for container, key, value in [(3, 'ClassLoader_NULL', False), (3, 'pending_clear', False),
                                      (3, 'Context_or_Java_or_code_writes', True), (4, 'loader_id', 1),
                                      (4, 'module_id', 64), (4, 'owned_buffers', 1)]:
            saved = copy.deepcopy(self.args[container])
            self.args[container][key] = value
            with self.assertRaises(ValueError): self.reserve()
            self.args[container] = saved
        self.args[3]['class_name']['text'] = 'p.Other'
        with self.assertRaises(ValueError): self.reserve()

    def test_raw_class_hash_mismatch_is_rejected(self):
        path = Path(self.args[1]['input']['class_file']['path'])
        path.write_bytes(path.read_bytes() + b'\0')
        with self.assertRaises((ValueError, AssertionError)): self.reserve()

    def test_original_binary_name_collision_is_rejected(self):
        self.args[7].append(dict(id=3, name='p/Generated', origin=dict(loader='bootstrap', sha256='0'*64)))
        with self.assertRaises(ValueError): self.reserve()

    def test_previous_identity_gap_is_rejected(self):
        self.args[0]['type_capacity'] += 1
        with self.assertRaises(ValueError): self.reserve()

    def test_source_receipts_are_required(self):
        self.sources = {}
        with self.assertRaises(ValueError): self.reserve()

    def test_default_interface_initialization_is_source_derived(self):
        ref = self.args[5][2]['class_file']
        blob = class_bytes('p/I', 'java/lang/Object', 0x601, methods=[('defaultMethod', 1)])
        Path(ref['path']).write_bytes(blob)
        ref['digest'] = dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest())
        self.args[7][2]['origin']['sha256'] = ref['digest']['sha256']
        self.assertEqual(self.reserve()['named_additions'][0]['initialization_interfaces'], [2])

    def application_domain(self):
        self.args[1]['provenance'].update(loader='application',module='66:jdk.proxy2')
        self.args[2]['definition']['loader']='application'
        self.args[7][2]['origin']['loader']='application'
        capture=self.args[3]
        capture.update(ClassLoader_NULL=False,bootstrap_loader_key=2,actual_loader_root_matches=[2],
            argv=[4096],ClassLoader_object=dict(oop=4096))
        capture['published_dynamic_Modules']=[dict(module_id=66,loader_id=2,loader_oop=4096,
            Module=dict(oop=8192),actual_loader_matches_request=True,name=dict(text='jdk.proxy2'),
            packages=[dict(name='p')])]
        self.args[4]=dict(module_id=66,loader_id=2,canonical_Module=8192,name='jdk.proxy2',
            loader_oop=4096,publication_observed_in_clean_request=True,packages=['p'])

    def clean_bootstrap_domain(self):
        self.args[3].update(actual_loader_root_matches=[0],argv=[0],ClassLoader_object=dict(oop=0),
            published_dynamic_Modules=[dict(module_id=65,loader_id=0,loader_oop=0,Module=dict(oop=8192),
                actual_loader_matches_request=True,name=dict(text='jdk.proxy1'),packages=[dict(name='p')])])
        self.args[4]=dict(module_id=65,loader_id=0,canonical_Module=8192,name='jdk.proxy1',loader_oop=0,
            publication_observed_in_clean_request=True,packages=['p'])

    def test_clean_bootstrap_module_does_not_require_invented_post_failure_receipt(self):
        self.clean_bootstrap_domain();row=self.reserve()['named_additions'][0]
        self.assertEqual((row['class_mirror']['loader'],row['class_mirror']['module']),(0,65))
        self.assertNotIn('publication_retained_at_next_failure',self.args[4])
        self.assertFalse(row['runtime_admission_complete'])

    def test_clean_bootstrap_module_loader_and_package_must_match_same_request(self):
        self.clean_bootstrap_domain()
        for container,key,value in [(3,'actual_loader_root_matches',[2]),(3,'ClassLoader_object',dict(oop=4096)),
                                    (4,'canonical_Module',8193),(4,'loader_oop',4096),(4,'packages',['other']),
                                    (4,'publication_observed_in_clean_request',False)]:
            saved=copy.deepcopy(self.args[container]);self.args[container][key]=value
            with self.assertRaises(ValueError,msg=key):self.reserve()
            self.args[container]=saved

    def test_failed_clean_observation_cannot_downgrade_to_legacy_publication(self):
        self.clean_bootstrap_domain()
        self.args[4].update(publication_observed_in_clean_request=False,publication_retained_at_next_failure=True,owned_buffers=0)
        with self.assertRaises(ValueError):self.reserve()

    def test_clean_bootstrap_duplicate_observed_module_is_rejected(self):
        self.clean_bootstrap_domain()
        self.args[3]['published_dynamic_Modules']*=2
        with self.assertRaises(ValueError):self.reserve()

    def test_application_loader_keeps_bootstrap_parent_and_application_interface(self):
        self.application_domain();row=self.reserve()['named_additions'][0]
        self.assertEqual((row['class_mirror']['loader'],row['class_mirror']['module']),(2,66))
        self.assertEqual(row['type']['defining_loader'],'application')
        self.assertEqual(row['type']['ancestors'],[0,1,2])
        self.assertFalse(row['runtime_admission_complete'])

    def test_application_loader_requires_actual_canonical_module_and_package(self):
        self.application_domain()
        for container,key,value in [(3,'actual_loader_root_matches',[1]),(3,'ClassLoader_object',dict(oop=4097)),
                                    (4,'canonical_Module',8193),(4,'loader_oop',0),
                                    (4,'publication_observed_in_clean_request',False),(4,'packages',['other'])]:
            saved=copy.deepcopy(self.args[container]);self.args[container][key]=value
            with self.assertRaises(ValueError,msg=key):self.reserve()
            self.args[container]=saved

    def test_second_named_append_preserves_first_class_and_identity_ledgers(self):
        first=self.reserve();retained=copy.deepcopy(first['all_named_additions'])
        self.args[0]=first;self.application_domain()
        definition=self.args[2]['definition'];definition.update(runtime_type_id=5,logical_class_id=5,
            methods=[14,15,16],fields=[23,24])
        self.args[2]['runtime_type_id']=5
        for ordinal,method in enumerate(self.args[2]['methods']):method['method_uid']=14+ordinal
        second=self.reserve()
        self.assertEqual(second['all_named_additions'][:-1],retained)
        self.assertEqual((second['type_capacity'],second['method_capacity'],second['field_capacity']),(6,17,25))
        self.assertEqual(second['all_slots'],first['all_slots'])
        # Identical binary names are separate only in distinct defining loaders.
        self.assertEqual([r['class_mirror']['loader']for r in second['all_named_additions']],[0,2])


class OriginalResolverTests(unittest.TestCase):
    def catalogue(self):
        return [dict(id=i,name=name,origin=dict(loader=loader))for i,(name,loader)in enumerate([
            ('p/Base','bootstrap'),('p/Base','application'),('p/I','application')])]

    def test_parent_first_resolution_uses_complete_loader_qualified_catalogue(self):
        resolve=API.original_resolver(self.catalogue())
        self.assertEqual(resolve('p/Base',2),0)
        self.assertEqual(resolve('p/I',2),2)
        with self.assertRaises(ValueError):resolve('p/I',0)

    def test_unknown_custom_loaders_and_duplicate_names_are_rejected(self):
        rows=self.catalogue();rows[1]['origin']['loader']='custom'
        with self.assertRaises(ValueError):API.original_resolver(rows)
        rows=self.catalogue();rows[1]['origin']['loader']='bootstrap'
        with self.assertRaises(ValueError):API.original_resolver(rows)

    def test_invalid_caller_loader_ids_are_rejected(self):
        resolve=API.original_resolver(self.catalogue())
        for lid in(-1,3,True,'application'):
            with self.assertRaises(ValueError):resolve('p/Base',lid)

    def test_original_inventory_application_alias_is_the_same_loader_domain(self):
        rows=self.catalogue();rows[2]['origin']['loader']='vanilla-application'
        self.assertEqual(API.original_resolver(rows)('p/I',2),2)
        rows.append(dict(id=3,name='p/I',origin=dict(loader='application')))
        with self.assertRaises(ValueError):API.original_resolver(rows)


if __name__ == '__main__':
    unittest.main()
