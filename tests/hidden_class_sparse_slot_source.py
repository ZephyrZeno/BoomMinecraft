"""Pure Source checks for explicit HCD capacity and sparse definition slots.

Uses committed renderer/fragments and synthetic Source fixtures only. No native
heap, assembler, linked image, external archive or saved development receipt.
"""
import copy
import importlib.util
from pathlib import Path
import re
import sys
import unittest

sys.dont_write_bytecode=True
ROOT=next(path for path in Path(__file__).resolve().parents
    if(path/'Cargo.toml').is_file()and(path/'scripts/hidden-class-sparse-slot-source.py').is_file())


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    sys.modules[name]=value;spec.loader.exec_module(value);return value


API=load('sparse_slot_test_Source',ROOT/'scripts/hidden-class-sparse-slot-source.py')
OLD=load('sparse_slot_test_old5_Source',ROOT/'scripts/hidden-class-captured-policy-source.py')
FIXTURE=load('sparse_slot_test_original_policy_model',ROOT/'tests/hidden_class_bank_policy_source.py')


def original5():
    return OLD.assembly(*[(ROOT/'native/providers'/('hidden_class_define_v'+str(i)+'.asm.inc')).read_text(encoding='utf8')
        for i in(3,4,5)])


def procedures(text):
    return{m[1]:m[0]for m in re.finditer(r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP[^\n]*$',text)}


def map_values(text):
    section=text.split(API.MAP+' LABEL DWORD\n',1)[1].split('.data?\n',1)[0]
    return[int(value)for line in section.splitlines()for value in line.removeprefix(' DWORD ').split(',')]


class HiddenClassSparseSlotSource(unittest.TestCase):
    def fixture(self):
        model,slots,blobs=FIXTURE.HiddenBankPolicySource.model(None)
        model['template_definition_sources']=[None,None]
        return model,slots,blobs

    def render(self,*,sparse=False,capacity=None):
        model,slots,blobs=self.fixture()
        if sparse:
            slots[1].update(type_id=104,class_root_index=104,class_descriptor='boom_class104',type_descriptor='boom_t104')
        ids=[s['type_id']for s in slots]
        cap=capacity if capacity is not None else 105 if sparse else 103
        text,proof=API.data_assembly_v6(model,slots,blobs,cap,ids,
            excluded_normal_ids=[101,102,103]if sparse else[102])
        return text,proof,model,slots,blobs

    def test_dense_slots_with_larger_global_capacity_do_not_create_an_extra_slot(self):
        text,proof,model,slots,blobs=self.render()
        self.assertEqual(map_values(text),[100,101])
        self.assertEqual(proof['slot_map']['global_type_capacity'],103)
        self.assertEqual(proof['slot_map']['slot_map_count'],2)
        self.assertEqual(proof['before_implicit_bank5_Source'],API.B.data_assembly_v5(model,slots,blobs))
        self.assertIn('boom_hidden_class_records BYTE 256 DUP(?)',text)

    def test_sparse_slot_uses_its_real_type_and_class_root_not_base_plus_ordinal(self):
        text,proof,_,_,_=self.render(sparse=True)
        self.assertEqual(map_values(text),[100,104])
        self.assertEqual(proof['slot_map']['excluded_normal_ids'],[101,102,103])
        self.assertIn(' DWORD 104,1\n',text)
        self.assertIn(' QWORD OFFSET test_class_roots+832,0\n',text)
        self.assertNotIn(' DWORD 101,1\n',text)

    def test_original_renderer_still_rejects_a_sparse_input(self):
        _,_,model,slots,blobs=self.render(sparse=True)
        with self.assertRaises(ValueError):API.B.data_assembly_v5(model,slots,blobs)

    def test_whole_data_inverse_restores_old_bank_source_and_mutable_record_storage(self):
        text,proof,_,_,_=self.render()
        inverse=text
        for row in reversed(proof['source_edits']):
            if 'before'in row:
                self.assertEqual(inverse.count(row['after']),1)
                inverse=inverse.replace(row['after'],row['before'],1)
            else:
                self.assertEqual(inverse.count(row['text']),1)
                inverse=inverse.replace(row['text'],'',1)
        self.assertEqual(inverse,proof['before_implicit_bank5_Source'])
        self.assertEqual(text.split('.data?\n',1)[1],inverse.split('.data?\n',1)[1])
        self.assertLess(text.index('.const\n'),text.index(API.MAP+' LABEL DWORD'))
        self.assertLess(text.index(API.MAP+' LABEL DWORD'),text.index('.data?\n'))

    def test_policy_storage_and_classfile_mutations_remain_rejected(self):
        for key,value in(('flags',10),('loader_index',0),('static_root_cells',1),('nullable_initializer',0)):
            model,slots,blobs=self.fixture();model['template_policies'][1][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                API.data_assembly_v6(model,slots,blobs,103,[100,101],excluded_normal_ids=[102])
        model,slots,blobs=self.fixture();blobs[1]=blobs[1][:-1]+bytes([blobs[1][-1]^1])
        with self.assertRaises(ValueError):API.data_assembly_v6(model,slots,blobs,103,[100,101])

    def test_bad_count_order_first_id_and_capacity_are_rejected(self):
        model,slots,_=self.fixture()
        for cap,ids in((103,[100]),(103,[100,100]),(103,[101,100]),(103,[101,102]),
            (101,[100,101]),(0,[100,101]),(0x100001,[100,101]),(103,[100,True])):
            with self.subTest(cap=cap,ids=ids),self.assertRaises(ValueError):
                API.validate_slot_map(model,slots,cap,ids)

    def test_slot_identity_root_index_and_ordinary_overlap_are_rejected(self):
        model,slots,_=self.fixture()
        wrong=copy.deepcopy(slots);wrong[1]['class_root_index']=100
        with self.assertRaises(ValueError):API.validate_slot_map(model,wrong,103,[100,101])
        wrong=copy.deepcopy(slots);wrong[1]['type_id']=102
        with self.assertRaises(ValueError):API.validate_slot_map(model,wrong,103,[100,101])
        with self.assertRaises(ValueError):API.validate_slot_map(model,slots,103,[100,101],excluded_normal_ids=[101])

    def test_more_than_one_hole_and_non_tail_normal_types_are_valid_source(self):
        model,slots,_=self.fixture();slots=copy.deepcopy(slots)
        slots[1].update(type_id=110,class_root_index=110)
        result=API.validate_slot_map(model,slots,111,[100,110],excluded_normal_ids=list(range(101,110)))
        self.assertEqual(result['slot_type_ids'],[100,110]);self.assertEqual(result['slot_map_count'],2)

    def test_old_private_procedures_and_native_exports_remain_exact(self):
        before=original5();after,proof=API.assembly_v6(before)
        old,new=procedures(before),procedures(after)
        self.assertEqual({n:b for n,b in old.items()if n not in API.EXPORTS},
            {n:new[n]for n in old if n not in API.EXPORTS})
        self.assertEqual(set(re.findall(r'^PUBLIC (\w+)',after,re.M)),OLD.EXPORTS)
        self.assertEqual(len(re.findall(r'^\w+ PROC',after,re.M)),len(new))
        self.assertTrue(proof['complete_original_ABI1_to5_TU_inverse'])
        for name,target in proof['old_export_private_renames'].items():
            expected=old[name].replace(name,target).replace(target+' PROC\n',target+' PROC PRIVATE\n')
            self.assertEqual(new[target],expected)

    def test_no_native_mutable_globals_or_java_method_bodies_are_added(self):
        text,proof=API.assembly_v6(original5())
        self.assertNotIn('.data?',text)
        self.assertEqual(proof['Pool_ABI'],6);self.assertEqual(proof['Bank_ABI'],5);self.assertEqual(proof['Record_bytes'],128)
        self.assertFalse(any(n.startswith('boom_m')for n in re.findall(r'^PUBLIC (\w+)',text,re.M)))
        self.assertEqual(set(re.findall(r'^EXTERN (\w+):\w+$',text,re.M))-
            set(re.findall(r'^EXTERN (\w+):\w+$',original5(),re.M)),{API.MAP})

    def test_unrecognized_tu_extra_export_or_source_anchor_is_rejected(self):
        source=original5()
        for bad in(source.replace('\nEND\n','\nPUBLIC unrelated\nEND\n'),
            source.replace('hcd5_pool_valid PROC PRIVATE','unknown_pool_valid PROC PRIVATE'),
            source.replace('\n','\r\n')):
            with self.subTest(tail=bad[-25:]),self.assertRaises(ValueError):API.assembly_v6(bad)


if __name__=='__main__':unittest.main()
