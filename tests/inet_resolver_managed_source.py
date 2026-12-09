"""Portable helper projection/emission guards; not native/game evidence."""
from pathlib import Path
import copy
import importlib.util
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('resolver_managed_Source_tests',ROOT/'scripts/inet-resolver-managed-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def model():
    helpers,table=F.project_helpers()
    callbacks={key:dict(symbol='boom_m'+str(2000+i))for i,key in enumerate(['constructor','encoding','charset','getBytes','concat'])}
    records={key:dict(Class=dict(id=i+1),callback=dict(symbol='boom_m'+str(1000+i)))for i,(key,_,_)in enumerate(F.RECORDS)}
    fields={key:dict(offset=i*4,member=dict(owner=31 if key=='DNSM_HOST_NAME'else 32))for i,key in enumerate(F.FIELDS)}
    return dict(verified=True,rule='original_windows_managed_resolver_v1',projected_helpers=helpers,cp1252_table=table,
        fields=fields,records=records,callbacks=callbacks,encodings=F.ENCODINGS,string_shape=dict(class_id=30,value_offset=0,coder_offset=12,payload_bytes=14),
        compact_strings=True,throwable=dict(id=33),reference_array=dict(id=34),methods=[dict(method=3001,class_id=35,operation=0),dict(method=3002,class_id=36,operation=1)])


class ManagedResolverSourceTests(unittest.TestCase):
    def test_whole_private_helpers(self):
        rows,table=F.project_helpers();self.assertEqual([r['name']for r in rows],list(F.HELPERS))
        for row in rows:self.assertEqual(row['after'].replace('dnsx_','hnam_'),row['before'])
    def test_table_locked(self):
        _,table=F.project_helpers();self.assertEqual(table.count('0FFFDh'),5);self.assertIn('020ACh',table)
    def test_eighth_latin_alias(self):
        self.assertEqual(len(F.ENCODINGS),8);self.assertEqual(F.ENCODINGS[-1],('ISO-8859-1',2))
    def test_emit_pool_and_original_callbacks(self):
        text=F.assembly(model());self.assertIn('DWORD 04D534E44h,1,320,0',text)
        self.assertIn('OFFSET boom_m2003,OFFSET boom_m2004',text)
    def test_native_trace_boundaries(self):
        text=F.assembly(model())
        for uid in(3001,3002):self.assertIn(f'PUBLIC boom_m{uid}_native',text);self.assertIn(f'boom_trace_method{uid}',text)
    def test_no_host_game_fallback(self):
        text=F.assembly(model())
        for token in('java.exe','Graal','python','rustc'):self.assertNotIn(token,text)
    def test_current_helper_body(self):
        p=model();p['projected_helpers'][0]['after']+='nop\n'
        with self.assertRaises(ValueError):F.assembly(p)
    def test_current_table_body(self):
        p=model();p['cp1252_table']+=' WORD 0\n'
        with self.assertRaises(ValueError):F.assembly(p)
    def test_verified_required(self):
        p=model();p['verified']=False
        with self.assertRaises(ValueError):F.assembly(p)
    def test_rule_required(self):
        p=model();p['rule']='query-only'
        with self.assertRaises(ValueError):F.assembly(p)
    def test_complete_native_record_order(self):
        text=F.assembly(model());positions=[text.index('QWORD OFFSET boom_class'+str(i)+',OFFSET boom_layout'+str(i))for i in range(1,7)]
        self.assertEqual(positions,sorted(positions))
    def test_current_core_model_required(self):
        with self.assertRaises(ValueError):F.qualify(None,None,None,None,{},None,{},None,{})
    def test_unbound_core_required(self):
        q=dict(verified=True,rule='original_windows_resolver_query_core_v1',Java_native_entries_bound=True)
        with self.assertRaises(ValueError):F.qualify(None,None,None,None,q,None,{},None,{})
    def test_codec_predecessor_required(self):
        q=dict(verified=True,rule='original_windows_resolver_query_core_v1',Java_native_entries_bound=False)
        with self.assertRaises(ValueError):F.qualify(None,None,None,None,q,None,{},None,{})
    def refs_case(self,refs):
        q=dict(verified=True,rule='original_windows_resolver_query_core_v1',Java_native_entries_bound=False,inputs=[])
        h=dict(verified=True,rule='original_windows_local_hostname_v1',inputs=[])
        with patch.object(F.A,'checked',return_value=Path(__file__)):
            F.qualify(None,None,None,None,q,{},h,{},refs)
    def test_exact_reference_set(self):
        with self.assertRaises(ValueError):self.refs_case({})
    def test_reference_digest(self):
        refs={name:dict(path=__file__,digest=dict(size=1,sha256='0'*64))for name in F.REFERENCES}
        with self.assertRaises(ValueError):self.refs_case(refs)


if __name__=='__main__':unittest.main()
