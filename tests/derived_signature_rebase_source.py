"""Capacity-only source rebasing guards; no assembly or Java execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys
import unittest
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('source_signature_rebase',ROOT/'scripts/derived-signature-rebase-source.py')
API=importlib.util.module_from_spec(spec);spec.loader.exec_module(API)


def pool(cap):
    ids=dict(zip(('Object','MemberName','NativeEntryPoint',*'ZBCSIJFDV'),range(12)))
    sorts=bytes([1,1,1,*range(2,11)]+[0]*(16-12)+[1]*(cap-16))
    model=dict(schema='BSPC128_original_type_sorts_v1',type_capacity=cap,source_epoch=17,namespace_token=29,
        canonical_type_ids=ids,maximum_parameter_slots=255,
        type_sort_table=dict(digest=dict(size=cap,sha256=hashlib.sha256(sorts).hexdigest())))
    return model,sorts


def record(model,sorts,kind,args,result):
    ids=model['canonical_type_ids'];slots=sum(2 if i in (ids['J'],ids['D'])else 1 for i in args)
    return struct.pack('<8I2Q2IQ',0x4e475342,1,64,64+4*len(args),kind,len(args),slots,result,
        model['source_epoch'],model['namespace_token'],model['type_capacity'],1,0)+struct.pack('<'+'I'*len(args),*args)


def declarations(keys,*,width=16,newline=b'\n'):
    text=b'option casemap:none'+newline+b'.data?'+newline+b'original_static QWORD ?'+newline+b'.const'+newline
    for name,raw in keys.items():
        text+=name.encode()+b' LABEL BYTE'+newline
        for at in range(0,len(raw),width):text+=b' BYTE '+b','.join(str(b).encode()for b in raw[at:at+width])+newline
    return text+b'.code'+newline+b'original_method PROC'+newline+b' xor eax,eax'+newline+b' ret'+newline+b'original_method ENDP'+newline+b'END'+newline


class SignatureRebase(unittest.TestCase):
    def setUp(self):
        self.old,self.os=pool(16);self.new,self.ns=pool(18)
        ids=self.old['canonical_type_ids']
        self.keys={'old_special':record(self.old,self.os,3,[ids['Object'],ids['I'],ids['MemberName']],ids['V']),
                   'old_static':record(self.old,self.os,2,[ids['Object'],ids['MemberName']],ids['Object'])}
        self.source=declarations(self.keys)

    def project(self,*,source=None,keys=None,old=None,os=None,new=None,ns=None,canonicalize=record):
        return API.project(self.source if source is None else source,self.keys if keys is None else keys,
            self.old if old is None else old,self.os if os is None else os,self.new if new is None else new,
            self.ns if ns is None else ns,canonicalize=canonicalize)

    def test_full_keys_and_all_nonkey_source_bytes_preserved(self):
        for newline,width in [(b'\n',16),(b'\r\n',32)]:
            source=declarations(self.keys,newline=newline,width=width)
            after,proof=self.project(source=source)
            expected={name:raw[:48]+struct.pack('<I',18)+raw[52:]for name,raw in self.keys.items()}
            self.assertEqual(after,declarations(expected,newline=newline,width=width))
            self.assertEqual(len(proof['source_edits']),2)
            self.assertTrue(proof['complete_original_source_inverse'])
            self.assertFalse(proof['machine_or_runtime_admission'])
            self.assertFalse(proof['selected_Code_classes_statics_roots_or_runtime_guards_changed'])

    def test_every_label_is_independently_checked_with_production_callback(self):
        calls=[]
        def oracle(model,sorts,kind,args,result):
            calls.append((model['type_capacity'],kind,tuple(args),result))
            return record(model,sorts,kind,args,result)
        self.project(canonicalize=oracle)
        self.assertEqual([c[0]for c in calls],[16,18,16,18])

    def test_repeated_shape_labels_cannot_be_omitted(self):
        keys={'one':self.keys['old_special'],'two':self.keys['old_special']};source=declarations(keys)
        with self.assertRaises(ValueError):self.project(source=source,keys={'one':keys['one']})
        after,proof=self.project(source=source,keys=keys)
        self.assertEqual(proof['key_count'],2);self.assertNotEqual(after,source)

    def test_old_sort_prefix_change_is_rejected_even_with_new_digest(self):
        model=copy.deepcopy(self.new);sorts=bytearray(self.ns);sorts[15]=1;sorts=bytes(sorts)
        model['type_sort_table']['digest']['sha256']=hashlib.sha256(sorts).hexdigest()
        with self.assertRaises(ValueError):self.project(new=model,ns=sorts)

    def test_epoch_namespace_and_canonical_identity_changes_are_rejected(self):
        for key in ('source_epoch','namespace_token'):
            new=copy.deepcopy(self.new);new[key]+=1
            with self.subTest(key=key):
                with self.assertRaises(ValueError):self.project(new=new)
        new=copy.deepcopy(self.new);new['canonical_type_ids']['Object']=12
        with self.assertRaises(ValueError):self.project(new=new)

    def test_non_growth_and_sort_digest_mismatch_are_rejected(self):
        with self.assertRaises(ValueError):self.project(new=self.old,ns=self.os)
        new=copy.deepcopy(self.new);new['type_sort_table']['digest']['sha256']='0'*64
        with self.assertRaises(ValueError):self.project(new=new)

    def test_wrong_old_record_or_incomplete_source_coverage_is_rejected(self):
        wrong=dict(self.keys);wrong['old_special']=wrong['old_special'][:-1]+b'\xff'
        with self.assertRaises(ValueError):self.project(keys=wrong)
        source=self.source.replace(b'old_special LABEL BYTE',b'other LABEL BYTE')
        with self.assertRaises(ValueError):self.project(source=source)
        source=self.source.replace(b'old_special LABEL BYTE',b'old_static LABEL BYTE')
        with self.assertRaises(ValueError):self.project(source=source)

    def test_noncapacity_canonicalizer_change_is_rejected(self):
        def changed(model,sorts,kind,args,result):
            raw=record(model,sorts,kind,args,result)
            return raw[:28]+struct.pack('<I',model['canonical_type_ids']['Object'])+raw[32:]if model['type_capacity']==18 else raw
        with self.assertRaises(ValueError):self.project(canonicalize=changed)
        self.assertEqual(self.source,declarations(self.keys))

    def test_unsupported_record_ABI_and_kind_are_rejected(self):
        for offset,value in [(4,2),(16,6),(48,15)]:
            keys=dict(self.keys);raw=keys['old_special'];keys['old_special']=raw[:offset]+struct.pack('<I',value)+raw[offset+4:]
            with self.subTest(offset=offset):
                with self.assertRaises(ValueError):self.project(source=declarations(keys),keys=keys)

    def test_missing_tail_or_noncanonical_reference_key_is_rejected(self):
        ids=self.old['canonical_type_ids']
        for args in ([ids['Object'],ids['I'],ids['Object']],[ids['MemberName'],ids['MemberName']]):
            raw=record(self.old,self.os,3,args,ids['V']);keys={'bad':raw}
            with self.subTest(args=args):
                with self.assertRaises(ValueError):self.project(source=declarations(keys),keys=keys)

    def test_stale_reapplication_is_rejected(self):
        after,_=self.project()
        with self.assertRaises(ValueError):self.project(source=after)


if __name__=='__main__':unittest.main()
