"""Pure source/binding boundaries. Native definition evidence is separate."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('hidden_class_source',ROOT/'scripts/hidden-class-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)


class Source(unittest.TestCase):
    def setUp(self):
        # Renderer-only span. Real Classfile verification is compiler-owned;
        # this fixture never presents these bytes for runtime admission.
        self.raw=b'checked-compiler-template-span'
        self.model=dict(classfile_sha256=hashlib.sha256(self.raw).hexdigest(),baseline_type_capacity=100,
            source_epoch=12,namespace_token=34,flags=10,profile=1,initialize_mask=3,
            Class_field_offsets=dict(classData=32,classLoader=24,module=16,name=8),Class_reference_prefix=14,
            nominal_internal_name='fixture/Hidden',lookup_type_id=5,class_data_type_id=5,Class_type_id=1,
            String_type_id=2,original_native_uid=77,byte_array_type_id=9)
        self.slots=[dict(type_id=100+i,class_descriptor='class_'+str(i),type_descriptor='type_'+str(i),
            class_root_symbol='class_roots',class_root_index=100+i,static_root_symbol='static_roots',
            static_root_addend=i*16,static_root_cells=1,first_method_uid=200+i*2,method_count=2)for i in range(2)]

    def reject(self,alter):
        alter()
        with self.assertRaises((ValueError,TypeError)):
            S.data_assembly(self.model,self.slots,self.raw)

    def test_explicit_IDs_roots_and_inputs_preserved(self):
        before=copy.deepcopy((self.model,self.slots));text=S.data_assembly(self.model,self.slots,self.raw)
        self.assertEqual(before,(self.model,self.slots))
        self.assertIn('DWORD 050434448h,1,256,2',text)
        self.assertIn('OFFSET class_roots+800,OFFSET static_roots+0',text)
        self.assertIn('OFFSET class_roots+808,OFFSET static_roots+16',text)
        self.assertIn('boom_hidden_class_records BYTE 256 DUP(?)',text)

    def test_digest_mismatch(self):self.reject(lambda:self.model.update(classfile_sha256='0'*64))
    def test_empty_template(self):self.reject(lambda:setattr(self,'raw',b''))
    def test_no_slot(self):self.reject(lambda:self.slots.clear())
    def test_source_epoch_missing(self):self.reject(lambda:self.model.update(source_epoch=0))
    def test_namespace_missing(self):self.reject(lambda:self.model.update(namespace_token=0))
    def test_changed_hidden_flags(self):self.reject(lambda:self.model.update(flags=14))
    def test_unproved_unloading_profile(self):self.reject(lambda:self.model.update(profile=2))
    def test_unsupported_initialize_mask(self):self.reject(lambda:self.model.update(initialize_mask=4))
    def test_Class_data_outside_reference_prefix(self):self.reject(lambda:self.model['Class_field_offsets'].update(classData=112))
    def test_Class_data_aliases_module(self):self.reject(lambda:self.model['Class_field_offsets'].update(classData=16))
    def test_Class_data_misaligned(self):self.reject(lambda:self.model['Class_field_offsets'].update(classData=33))
    def test_old_or_reordered_type_identity(self):self.reject(lambda:self.slots[0].update(type_id=99))
    def test_wrong_canonical_root_ownership(self):self.reject(lambda:self.slots[0].update(class_root_index=101))
    def test_misaligned_static_span(self):self.reject(lambda:self.slots[0].update(static_root_addend=1))
    def test_negative_root_count(self):self.reject(lambda:self.slots[0].update(static_root_cells=-1))
    def test_overlapping_member_namespace(self):self.reject(lambda:self.slots[1].update(first_method_uid=201))
    def test_symbol_injection(self):self.reject(lambda:self.slots[0].update(class_descriptor='wrong\nEND'))

    def test_exact_symbol_bindings(self):
        with self.assertRaises(ValueError):S.data_assembly(self.model,self.slots,self.raw,symbols={})

    def test_standalone_END_rejected(self):
        with self.assertRaises(ValueError):S.assembly('END\n')

    def test_original_native_identity_required(self):
        native=dict(method=77,class_id=4,name='defineClass0',descriptor='bad',access=0x108,code_sha256=None)
        with self.assertRaises(ValueError):S.native_assembly(native,lambda *args:'')

    def original_native(self):
        raw=b'locked Class bytes supplied by original reader'
        row=dict(id=4,name='java/lang/ClassLoader',method_ids=[20,77],origin=dict(loader='bootstrap',source_id='jdk:java.base',sha256=hashlib.sha256(raw).hexdigest()))
        methods=[dict(name='other',descriptor='()V',access=8,code=b'body'),
            dict(name='defineClass0',descriptor='(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;[BIILjava/security/ProtectionDomain;ZILjava/lang/Object;)Ljava/lang/Class;',access=0x108,code=None)]
        return raw,row,methods

    def test_native_uses_original_declared_UID(self):
        raw,row,methods=self.original_native();native=S.project_native(row,raw,lambda b:(row['name'],methods))
        self.assertEqual(native['method'],77);self.assertFalse(native['new_ID_allocated'])

    def test_same_name_other_loader_not_original_native(self):
        raw,row,methods=self.original_native();row['origin']['loader']='application'
        with self.assertRaises(ValueError):S.project_native(row,raw,lambda b:(row['name'],methods))

    def test_native_with_Java_Code_rejected(self):
        raw,row,methods=self.original_native();methods[1]['code']=b'fake'
        with self.assertRaises(ValueError):S.project_native(row,raw,lambda b:(row['name'],methods))

    def test_changed_original_Class_rejected(self):
        raw,row,methods=self.original_native()
        with self.assertRaises(ValueError):S.project_native(row,raw+b'changed',lambda b:(row['name'],methods))


if __name__=='__main__':unittest.main()
