"""Exact Classfile-name metadata boundaries; these are renderer-only Classes."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('hidden_names_source_test',ROOT/'scripts/hidden-class-names-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)


def classfile(name):
    # Valid declaration-only input for a name renderer. It is never admitted as
    # compiled Code, an executable definition, or a native runtime fixture.
    def utf(text):
        data=text.encode('utf-8');return b'\x01'+struct.pack('>H',len(data))+data
    cp=utf(name)+b'\x07\x00\x01'+utf('java/lang/Object')+b'\x07\x00\x03'
    return bytes.fromhex('cafebabe00000041')+struct.pack('>H',5)+cp+struct.pack('>7H',0x30,2,4,0,0,0,0)


class Names(unittest.TestCase):
    def setUp(self):
        self.blobs=[classfile('fixture/HiddenA'),classfile('fixture/HiddenB')]
        self.model=dict(classfile_sha256=hashlib.sha256(self.blobs[0]).hexdigest(),
            template_sha256s=[hashlib.sha256(blob).hexdigest()for blob in self.blobs],
            template_internal_names=['fixture/HiddenA','fixture/HiddenB'],baseline_type_capacity=100,
            source_epoch=12,namespace_token=34,flags=10,profile=1,initialize_mask=3,
            Class_field_offsets=dict(classData=32,classLoader=24,module=16,name=8),Class_reference_prefix=14,
            nominal_internal_name='fixture/HiddenA',lookup_type_id=5,class_data_type_id=5,Class_type_id=1,
            String_type_id=2,original_native_uid=77,byte_array_type_id=9)
        self.slots=[dict(type_id=100+i,class_descriptor='class_'+str(i),type_descriptor='type_'+str(i),
            class_root_symbol='class_roots',class_root_index=100+i,static_root_symbol='static_roots',
            static_root_addend=i*16,static_root_cells=1,first_method_uid=200+i*2,method_count=2,template_index=i)for i in range(2)]

    def test_original_names_and_inputs_are_preserved(self):
        before=copy.deepcopy((self.model,self.slots,self.blobs))
        text=S.data_assembly_v3(self.model,self.slots,self.blobs)
        self.assertEqual(before,(self.model,self.slots,self.blobs))
        self.assertEqual(S.template_names(self.blobs),self.model['template_internal_names'])
        self.assertIn('DWORD 050434448h,3,256,2',text)
        self.assertIn('DWORD 0,1\n QWORD OFFSET hcd_template_name_0',text)
        self.assertIn('DWORD 1,1\n QWORD OFFSET hcd_template_name_1',text)
        self.assertIn('hcd_template_name_0 QWORD OFFSET hcd_expected_name',text)
        self.assertIn('hcd_template_name_1 QWORD OFFSET hcd_template_name_units_1',text)

    def test_same_byte_length_is_not_nominal_identity(self):
        self.assertEqual(len(self.blobs[0]),len(self.blobs[1]))
        self.assertNotEqual(self.blobs[0],self.blobs[1])
        self.model['template_internal_names'][1]='fixture/HiddenA'
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_reordered_names_are_rejected(self):
        self.model['template_internal_names'].reverse()
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_template0_cannot_relabel_original_public_header(self):
        self.model['nominal_internal_name']='fixture/HiddenB'
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_original_byte_hash_is_still_mandatory(self):
        self.model['template_sha256s'][1]='0'*64
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_unknown_Classfile_version_is_not_a_name_source(self):
        self.blobs[1]=self.blobs[1][:7]+b'\x40'+self.blobs[1][8:]
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_third_template_is_not_a_second_name_special_case(self):
        self.blobs.append(classfile('fixture/HiddenC'))
        self.model['template_sha256s'].append(hashlib.sha256(self.blobs[-1]).hexdigest())
        self.model['template_internal_names'].append('fixture/HiddenC')
        self.slots.append(dict(self.slots[1],type_id=102,class_descriptor='class_2',type_descriptor='type_2',
            class_root_index=102,static_root_addend=32,first_method_uid=204,template_index=2))
        text=S.data_assembly_v3(self.model,self.slots,self.blobs)
        self.assertIn('hcd_template_name_2 QWORD OFFSET hcd_template_name_units_2',text)
        self.assertIn('DWORD 102,2',text)

    def test_duplicate_full_template_is_not_an_alternate_name(self):
        self.blobs[1]=self.blobs[0]
        self.model['template_sha256s'][1]=self.model['template_sha256s'][0]
        self.model['template_internal_names'][1]=self.model['template_internal_names'][0]
        with self.assertRaises(ValueError):S.data_assembly_v3(self.model,self.slots,self.blobs)

    def test_original_ABI_files_remain_byte_exact(self):
        expected={'native/providers/hidden_class_define.asm.inc':'202cd3e86c1ecfa4238e83b6634b2704ce92cdec70650d68790f959cbde0103f',
            'native/providers/hidden_class_define_v2.asm.inc':'429cc771ebb8b739b283239f45f1968cfe7c65401f07044379406eb4cfe9a4b9',
            'scripts/hidden-class-source.py':'f6d94fea15b9e69d4efa07f46394dca060cfe70cec63be905d3a12070153e368'}
        for path,digest in expected.items():self.assertEqual(hashlib.sha256((ROOT/path).read_bytes()).hexdigest(),digest)


if __name__=='__main__':unittest.main()
