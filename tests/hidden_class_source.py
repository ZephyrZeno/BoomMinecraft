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


class MultipleTemplates(unittest.TestCase):
    def setUp(self):
        Source.setUp(self)
        self.blobs=[self.raw,self.raw+b'-second-template']
        self.model['template_sha256s']=[hashlib.sha256(b).hexdigest()for b in self.blobs]
        old=copy.deepcopy(self.slots)
        for slot in old:
            slot.update(type_id=slot['type_id']+2,class_root_index=slot['class_root_index']+2,
                class_descriptor=slot['class_descriptor']+'_new',type_descriptor=slot['type_descriptor']+'_new',
                first_method_uid=slot['first_method_uid']+4,static_root_addend=slot['static_root_addend']+32)
        self.slots+=old
        for i,slot in enumerate(self.slots):slot['template_index']=i//2

    def reject_multi(self,alter):
        alter()
        with self.assertRaises((ValueError,TypeError)):
            S.data_assembly_v2(self.model,self.slots,self.blobs)

    def test_directory_and_slot_template_ownership(self):
        before=copy.deepcopy((self.model,self.slots,self.blobs));text=S.data_assembly_v2(self.model,self.slots,self.blobs)
        self.assertEqual(before,(self.model,self.slots,self.blobs))
        self.assertIn('DWORD 050434448h,2,256,4',text)
        self.assertIn('QWORD OFFSET hcd_template_directory\n DWORD 2,32\n QWORD 6 DUP(0)',text)
        self.assertIn('DWORD 100,0\n',text);self.assertIn('DWORD 102,1\n',text)
        self.assertIn('QWORD OFFSET hcd_template_bytes_1,OFFSET class_0_new',text)
        self.assertIn('hcd_template_bytes_1 LABEL BYTE',text)

    def test_ABI1_renderer_still_has_no_directory(self):
        text=S.data_assembly(self.model,self.slots[:2],self.raw)
        self.assertIn('DWORD 050434448h,1,256,2',text)
        self.assertIn('QWORD 8 DUP(0)',text);self.assertNotIn('hcd_template_directory',text)

    def test_changed_second_template_hash(self):
        self.reject_multi(lambda:self.model['template_sha256s'].__setitem__(1,'0'*64))

    def test_duplicate_complete_templates_rejected(self):
        def duplicate():
            self.blobs[1]=self.blobs[0];self.model['template_sha256s'][1]=self.model['template_sha256s'][0]
        self.reject_multi(duplicate)

    def test_template0_legacy_identity_must_match(self):self.reject_multi(lambda:self.model.update(classfile_sha256='0'*64))
    def test_empty_directory_rejected(self):self.reject_multi(lambda:self.blobs.clear())
    def test_out_of_range_membership(self):self.reject_multi(lambda:self.slots[3].update(template_index=2))
    def test_missing_membership(self):self.reject_multi(lambda:self.slots[3].pop('template_index'))
    def test_template_without_owned_slot(self):self.reject_multi(lambda:[s.update(template_index=0)for s in self.slots])
    def test_empty_template_rejected(self):self.reject_multi(lambda:self.blobs.__setitem__(1,b''))


class ThreeTemplates(unittest.TestCase):
    def setUp(self):
        MultipleTemplates.setUp(self)
        self.blobs.append(self.blobs[1][:-1]+b'X')
        self.model['template_sha256s'].append(hashlib.sha256(self.blobs[2]).hexdigest())
        new=copy.deepcopy(self.slots[:2])
        for slot in new:
            slot.update(type_id=slot['type_id']+4,class_root_index=slot['class_root_index']+4,
                class_descriptor=slot['class_descriptor']+'_third',type_descriptor=slot['type_descriptor']+'_third',
                first_method_uid=slot['first_method_uid']+8,static_root_addend=slot['static_root_addend']+64,
                template_index=2)
        self.slots+=new

    def test_third_directory_ordinal_and_per_definition_bindings(self):
        before=copy.deepcopy((self.model,self.slots,self.blobs))
        text=S.data_assembly_v2(self.model,self.slots,self.blobs)
        self.assertEqual(before,(self.model,self.slots,self.blobs))
        self.assertIn('DWORD 050434448h,2,256,6',text)
        self.assertIn('QWORD OFFSET hcd_template_directory\n DWORD 3,32\n',text)
        self.assertIn('QWORD OFFSET hcd_template_bytes_2,'+str(len(self.blobs[2]))+'\n DWORD 2,2\n QWORD 0',text)
        self.assertIn('DWORD 104,2\n',text);self.assertIn('DWORD 105,2\n',text)
        self.assertIn('QWORD OFFSET hcd_template_bytes_2,OFFSET class_0_third',text)
        for slot in self.slots[:4]:
            self.assertIn('DWORD '+str(slot['type_id'])+','+str(slot['template_index'])+'\n',text)

    def test_same_length_distinct_third_template_has_separate_bytes(self):
        self.assertEqual(len(self.blobs[1]),len(self.blobs[2]))
        self.assertNotEqual(self.blobs[1],self.blobs[2])
        text=S.data_assembly_v2(self.model,self.slots,self.blobs)
        for ordinal in (1,2):
            label='hcd_template_bytes_'+str(ordinal)
            self.assertEqual(text.count(label+' LABEL BYTE'),1)
            self.assertIn('QWORD OFFSET '+label+','+str(len(self.blobs[ordinal])),text)

    def test_third_template_membership_need_not_use_contiguous_slots(self):
        for slot,ordinal in zip(self.slots,[2,0,1,2,0,1]):slot['template_index']=ordinal
        text=S.data_assembly_v2(self.model,self.slots,self.blobs)
        for slot in self.slots:
            self.assertIn('DWORD '+str(slot['type_id'])+','+str(slot['template_index'])+'\n',text)
        for ordinal in (0,1,2):self.assertIn(' DWORD '+str(ordinal)+',2\n QWORD 0',text)

    def test_third_template_hash_must_match_original_bytes(self):
        self.model['template_sha256s'][2]='0'*64
        with self.assertRaises(ValueError):S.data_assembly_v2(self.model,self.slots,self.blobs)


if __name__=='__main__':unittest.main()
