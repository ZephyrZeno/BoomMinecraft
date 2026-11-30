"""Small semantic Classfile/projection guards, no source selection or GPU run."""
import copy,hashlib,importlib.util,re,struct,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('gateway_source_unit_api',ROOT/'scripts/client-window-gateway-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
def fixture(kind,*,access=0x401,descriptor=None,clazz=0x601,loader='vanilla-application'):
    name='org/lwjgl/glfw/GLFW'+S.KINDS[kind-1]+'CallbackI';descriptor=descriptor or S.DESCRIPTORS[kind-1]
    cp=[]
    def utf(t):
        b=t.encode();cp.append(b'\1'+struct.pack('>H',len(b))+b);return len(cp)
    def cls(t):
        i=utf(t);cp.append(b'\7'+struct.pack('>H',i));return len(cp)
    this,parent,iface=cls(name),cls('java/lang/Object'),cls('org/lwjgl/system/CallbackI');method,desc=utf('invoke'),utf(descriptor)
    raw=struct.pack('>IHHH',0xcafebabe,0,52,len(cp)+1)+b''.join(cp)
    raw+=struct.pack('>6H',clazz,this,parent,1,iface,0)+struct.pack('>H',1)+struct.pack('>4H',access,method,desc,0)+b'\0\0'
    row=dict(id=1000+kind,name=name,access=clazz,interfaces=['org/lwjgl/system/CallbackI'],method_ids=[2000+kind],
        origin=dict(sha256=hashlib.sha256(raw).hexdigest(),loader=loader))
    return row,raw
def kinds():return[S.callback_kind(*fixture(k))for k in range(1,14)]
def model(rows=None,**kw):
    return S.project(kinds()if rows is None else rows,type_capacity=3000,source_epoch_sha256='11'*32,namespace_sha256='22'*32,
        heap_cell='heap_cell',rtyp='rtyp',jcls='jcls',**kw)
class GatewaySourceTests(unittest.TestCase):
    def test_real_parser_reads_exact_abstract_interface(self):
        row=S.callback_kind(*fixture(4));self.assertEqual((row['type_id'],row['declaration_uid'],row['descriptor'],row['argument_count']),(1004,2004,'(JII)V',3))
        self.assertIsNone(row['Code']);self.assertFalse(row['declaration_callable'])
    def test_Class_identity_and_loader_rejected(self):
        row,raw=fixture(4);row['origin']['sha256']='00'*32
        with self.assertRaisesRegex(ValueError,'identity'):S.callback_kind(row,raw)
        for loader in('bootstrap','another-loader'):
            with self.assertRaisesRegex(ValueError,'application-loader'):S.callback_kind(*fixture(4,loader=loader))
    def test_noninterface_and_changed_signature_rejected(self):
        for kw in[dict(access=0x101),dict(access=0x9),dict(descriptor='(JIII)V'),dict(clazz=0x421)]:
            with self.assertRaises(ValueError):S.callback_kind(*fixture(4,**kw))
    def test_production_missing_thunks_has_zero_mask_and_pointers(self):
        m=model();self.assertEqual(m['enabled_kind_mask'],0);self.assertTrue(all(not r['ready']for r in m['rows']))
        a=S.data_assembly(m);self.assertIn(' DWORD 3000,130,13,0',a);self.assertEqual(a.count(' QWORD 0,0\n'),13)
        self.assertEqual(a.count(' QWORD 0,cwg_epoch,cwg_namespace,0'),len(S.ARGCOUNTS))
        self.assertEqual(a.count(',080000001h,0,0'),len(S.ARGCOUNTS)) # no fabricated Java source IDs
        self.assertFalse(m['current_VM_root_span_registered']);self.assertFalse(m['source_adapter_installed'])
    def binding(self,kind=4):
        r=kinds()[kind-1];return dict(Class_SHA256=r['Class_SHA256'],descriptor=r['descriptor'],scope='controlled_native_fixture',type_symbol='interface_type',dispatcher='real_typed_fixture')
    def test_controlled_ordinary_callback_shape_is_separate(self):
        m=model(profile='controlled_native_fixture',bindings={4:self.binding()});self.assertEqual(m['enabled_kind_mask'],8)
        self.assertFalse(m['rows'][3]['production_callable']);self.assertIn(' QWORD interface_type,real_typed_fixture',S.data_assembly(m))
    def test_verified_boolean_cannot_create_actual_game_thunk(self):
        b=self.binding();b.update(scope='actual_selected_invokeinterface',selected=True,verified=True,source_proof=True,machine_proof=True,target_is_diagnostic=False)
        with self.assertRaisesRegex(ValueError,'unprovided'):model(bindings={4:b})
    def test_abstract_UID_is_not_a_raw_entry(self):
        b=self.binding();b['dispatcher']='boom_m2004'
        with self.assertRaisesRegex(ValueError,'Code0'):model(profile='controlled_native_fixture',bindings={4:b})
    def test_unimplemented_event_kind_cannot_be_enabled(self):
        with self.assertRaisesRegex(ValueError,'decoder'):model(profile='controlled_native_fixture',bindings={1:self.binding(1)})
    def test_unknown_kind_duplicate_or_namespace_change(self):
        for rows in[kinds()[:-1],list(reversed(kinds())),[kinds()[0]]*13]:
            with self.assertRaises(ValueError):model(rows)
        m=model();m['enabled_kind_mask']=1
        with self.assertRaisesRegex(ValueError,'mask'):S.data_assembly(m)
    def test_callback_arity_tamper_rejected(self):
        rows=kinds();rows[3]['argument_count']=4
        with self.assertRaisesRegex(ValueError,'argument'):model(rows)
    def test_native_symbols_are_not_source_injection(self):
        b=self.binding();b['dispatcher']='callback\n.code'
        with self.assertRaisesRegex(ValueError,'symbol'):model(profile='controlled_native_fixture',bindings={4:b})
        m=model();m['heap_cell']='heap\nEND'
        with self.assertRaisesRegex(ValueError,'symbol'):S.data_assembly(m)
    def test_whole_kernel_and_no_old_object_edits(self):
        text=S.KERNEL.read_text();self.assertEqual(S.assembly(),'option casemap:none\n'+text+'\nEND\n')
        with self.assertRaisesRegex(ValueError,'wrapper'):S.assembly(text+'END\n')
        self.assertIn('call DefSubclassProc',text);self.assertNotIn('EXTERN SetWindowLongPtrW',text)
        self.assertNotIn('mov DWORD PTR [rbx+6072]',text) # original close flag is read-only
if __name__=='__main__':unittest.main()
