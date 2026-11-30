"""Small source/ABI guards for the immutable allocation row directory."""
import copy
import importlib.util
from pathlib import Path
import unittest

PATH=Path(__file__).resolve().parents[1]/'scripts/unsafe-allocation-source.py'
SPEC=importlib.util.spec_from_file_location('allocation_source_guards',PATH)
S=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(S)

def row(ident=1,kind=0):
    return dict(tag_symbol=('boom_layout'if kind==0 else 'boom_t')+str(ident),primitive_tag=None,
        type_id=ident,kind=kind,payload_bytes=8 if kind==0 else 0,reference_prefix=1 if kind==0 else 0,shift=0 if kind==0 else 3)

def text(rows):
    lines=['option casemap:none','.const','PUBLIC boom_batch_runtime_rows','boom_batch_runtime_rows LABEL BYTE']
    for r in rows:
        tag='OFFSET '+r['tag_symbol']if r['tag_symbol']else str(r['primitive_tag'])
        lines+=[' QWORD '+tag+',OFFSET boom_t'+str(r['type_id']),' DWORD '+str(r['type_id'])+','+str(r['kind']),
            ' QWORD '+str(r['payload_bytes']),' DWORD '+str(r['reference_prefix'])+','+str(r['shift'])]
    return '\n'.join(lines+['END',''])

def parameters():
    pointers={i:'fixture_pointer_'+str(i)for i in range(16,152,8)}
    pointers.update({56:'boom_unsafe_allocate_instance_index',64:'boom_layout1',80:'boom_class3',88:'boom_layout3',112:'boom_class4',120:'boom_layout4'})
    return dict(type_capacity=16,source_epoch=17,namespace_token=31,
        ABI=dict(pool_symbol='boom_unsafe_allocate_instance_pool',pool_magic=0x50494155,pool_abi=1,pool_bytes=192),
        pointers=pointers,type_IDs=dict(Unsafe=1,Class=2,InstantiationException=3,IllegalAccessException=4))

class AllocationSourceTests(unittest.TestCase):
    def parse(self,content,count):
        return S.runtime_rows(content,row_count=count,type_capacity=16,rows_symbol='boom_batch_runtime_rows')
    def test_complete_actual_row_span(self):
        expected=[row(),row(10,2)];parsed,span=self.parse(text(expected),2)
        self.assertEqual(parsed,expected)
        self.assertEqual(span['bytes'],len(text(expected)[span['start']:span['end']]))
    def test_source_truncation_rejected(self):
        with self.assertRaises(ValueError):self.parse(text([row()]).replace(' DWORD 1,0\nEND','END'),1)
    def test_unexpected_source_tail_rejected(self):
        with self.assertRaisesRegex(ValueError,'after'):self.parse(text([row()]).replace('END',' DWORD 7\nEND'),1)
    def test_duplicate_source_type_rejected(self):
        with self.assertRaisesRegex(ValueError,'ownership'):self.parse(text([row(),row()]),2)
    def test_original_layout_tag_required(self):
        r=row();r['tag_symbol']='boom_layout2'
        with self.assertRaisesRegex(ValueError,'LOUT'):self.parse(text([r]),1)
    def test_reference_prefix_fits_payload(self):
        r=row();r['payload_bytes']=7
        with self.assertRaisesRegex(ValueError,'reference prefix'):self.parse(text([r]),1)
    def test_array_tag_and_shift_are_not_object_layout(self):
        for key,value in [('tag_symbol','boom_layout10'),('shift',0)]:
            with self.subTest(key=key):
                r=row(10,2);r[key]=value
                with self.assertRaisesRegex(ValueError,'Reference-array'):self.parse(text([r]),1)
    def test_only_normal_rows_indexed_with_physical_ordinal(self):
        rows=[row(10,2),row(1),row(2)]
        model=S.project(rows,**parameters())
        self.assertEqual(model['index'][1:3],[40,80]);self.assertIsNone(model['index'][10])
        self.assertEqual(model['normal_runtime_rows'],2)
        self.assertEqual(model['omitted_nonobject_or_missing_index_slots'],14)
    def test_duplicate_projected_type_rejected(self):
        with self.assertRaisesRegex(ValueError,'Duplicate'):S.project([row(),row()],**parameters())
    def test_out_of_range_type_rejected(self):
        with self.assertRaisesRegex(ValueError,'range'):S.project([row(16)],**parameters())
    def test_missing_layout_not_promoted(self):
        with self.assertRaisesRegex(ValueError,'unprovided'):S.project([row()],missing_layout_type_IDs=[1],**parameters())
    def test_invalid_namespace_rejected(self):
        for key,value in [('source_epoch',0),('namespace_token',2**64)]:
            with self.subTest(key=key):
                args=parameters();args[key]=value
                with self.assertRaisesRegex(ValueError,'namespace'):S.project([row()],**args)
    def test_frozen_pool_ABI_required(self):
        args=parameters();args['ABI']['pool_bytes']=128
        with self.assertRaisesRegex(ValueError,'UAIP192'):S.project([row()],**args)
    def test_all_pool_pointer_slots_required(self):
        args=parameters();del args['pointers'][144]
        with self.assertRaisesRegex(ValueError,'Every UAIP'):S.project([row()],**args)
    def test_type_identity_is_not_constructor_UID(self):
        args=parameters();args['pointers'][64]='boom_m41946'
        with self.assertRaisesRegex(ValueError,'allocation identities'):S.project([row()],**args)
    def test_assembler_symbol_injection_rejected(self):
        args=parameters();args['pointers'][16]='heap\n.code'
        with self.assertRaisesRegex(ValueError,'assembler symbol'):S.project([row()],**args)
    def test_readonly_source_no_new_layout_or_root(self):
        m=S.project([row(10,2),row(1)],**parameters());source,imports=S.assembly(m)
        self.assertIn('.const\n',source);self.assertNotIn('.data',source);self.assertNotIn('.code',source)
        self.assertIn('QWORD OFFSET boom_batch_runtime_rows+40',source)
        self.assertNotIn('boom_layout1 DWORD',source)
        self.assertEqual(source.count('PUBLIC '),2)
        self.assertTrue(m['no_new_layout_flags_initializer_constructor_UID_or_root'])

if __name__=='__main__':unittest.main()
