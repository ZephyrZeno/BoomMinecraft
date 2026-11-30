"""Source guards; optional locked original jar supplies assets, never Git files.

No GPU, native assembler, Guest, installer or actual shader compiler is run by
these tests. The separate build manifest records real glslang/SPIR-V results.
"""
import argparse,copy,hashlib,importlib.util,json,struct,unittest,uuid,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('vulkan_shader_source_tests',ROOT/'scripts/vulkan-shader-source.py');S=importlib.util.module_from_spec(s);s.loader.exec_module(S)
OPTIONS=None
class StructuralBoundaryTests(unittest.TestCase):
    def test_empty_truncated_and_unaligned_module_rejected(self):
        for raw in(b'',bytes(19),bytes(21)):
            with self.assertRaises(ValueError):S.reflect_spirv(raw,'vertex')
    def test_unknown_stage_rejected(self):
        with self.assertRaisesRegex(ValueError,'stage'):S.reflect_spirv(bytes(20),'geometry')
    def test_wrong_magic_version_bound_reserved_rejected(self):
        for values in[(0,0x10500,0,10,0),(0x07230203,0x10600,0,10,0),(0x07230203,0x10500,0,0,0),(0x07230203,0x10500,0,10,1)]:
            with self.assertRaisesRegex(ValueError,'header'):S.reflect_spirv(struct.pack('<5I',*values),'vertex')
    def test_zero_word_count_and_truncated_instruction_rejected(self):
        for tail in[(0,),(0x5000f,0)]:
            with self.assertRaisesRegex(ValueError,'instruction'):S.reflect_spirv(struct.pack('<'+'I'*(5+len(tail)),0x07230203,0x10500,0,100,0,*tail),'vertex')
    def test_module_without_entry_not_accepted_as_validated(self):
        with self.assertRaisesRegex(ValueError,'entry'):S.reflect_spirv(struct.pack('<5I',0x07230203,0x10500,0,10,0),'fragment')
    def test_output_cannot_escape_ignored_project_paths(self):
        with self.assertRaisesRegex(ValueError,'output'):S.build(jar='unused',expected_jar_sha256='00'*32,draw_class='x',draw_slot=0,
            format_class='f',element_class='e',type_class='t',mode_class='m',compiler='unused',output=ROOT/'shader.spv')

class OriginalClassAndResourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OPTIONS.jar is None:raise unittest.SkipTest('Supply locked --jar/--expected-jar-sha256; original assets are not bundled in Git')
        check=hashlib.sha256(OPTIONS.jar.read_bytes()).hexdigest();S.check(check==OPTIONS.expected_jar_sha256,'Locked test input jar changed')
        with zipfile.ZipFile(OPTIONS.jar)as z:
            cls.raws=[z.read(n+'.class')for n in('ezv','fbg','fbo','fbo$a',S.RS,'fbn$c')]
            cls.program,cls.vertex,cls.fragment=[z.read('assets/minecraft/shaders/core/blit_screen.'+ext)for ext in('json','vsh','fsh')]
        cls.contract=S.draw_contract(cls.raws[0],17,*cls.raws[1:]);cls.IR=S.parser()
    def model(self,**change):
        values=dict(program_json=self.program,vertex=self.vertex,fragment=self.fragment,contract=copy.deepcopy(self.contract));values.update(change)
        return S.project(**values)
    def test_original_profile_preserves_both_main_bodies(self):
        m=self.model();self.assertTrue(m['main_arithmetic_token_equal'])
        for name,raw in(('vertex',self.vertex),('fragment',self.fragment)):
            self.assertEqual(S.main_tokens(m['stages'][name]),S.main_tokens(raw.decode()))
        self.assertFalse(m['Java_adapter_installed']);self.assertFalse(m['Vulkan_draw_provider_implemented'])
    def test_original_Class_drives_POSITION_and_six_indices(self):
        self.assertEqual((self.contract['stride'],self.contract['attributes'][0]['GL_type']),(12,5126))
        self.assertEqual(self.contract['vertex_call_PCs'],[94,103,112,121]);self.assertEqual(self.contract['indices'],[0,1,2,2,3,0])
        self.assertEqual(self.contract['Code']['size'],150)
    def test_extra_or_changed_sampler_refused(self):
        for samplers in([{'name':'Sampler0'}],[{'name':'DiffuseSampler'},{'name':'Other'}]):
            p=json.loads(self.program);p['samplers']=samplers
            with self.assertRaisesRegex(ValueError,'JSON'):self.model(program_json=json.dumps(p).encode())
    def test_duplicate_JSON_key_refused(self):
        p=self.program.decode().replace('"vertex":','"vertex":"other","vertex":',1)
        with self.assertRaisesRegex(ValueError,'Duplicate'):self.model(program_json=p.encode())
    def test_uniform_UBO_domain_not_silently_admitted(self):
        p=json.loads(self.program);p['uniforms']=[dict(name='ModelViewMat',type='matrix4x4',count=16,values=[1.0]*16)]
        with self.assertRaisesRegex(ValueError,'JSON'):self.model(program_json=json.dumps(p).encode())
    def test_arithmetic_sample_and_depth_changes_refused(self):
        for change in(self.vertex.replace(b'* 2.0',b'* 3.0'),self.vertex.replace(b'1.0, 1.0',b'0.0, 1.0')):
            with self.assertRaisesRegex(ValueError,'arithmetic'):self.model(vertex=change)
        with self.assertRaisesRegex(ValueError,'arithmetic'):self.model(fragment=self.fragment.replace(b'texture(',b'textureLod('))
    def test_other_version_and_extra_directive_refused(self):
        for raw in(self.vertex.replace(b'version 150',b'version 450'),b'#extension GL_ARB_gpu_shader5: enable\n'+self.vertex):
            with self.assertRaisesRegex(ValueError,'directive'):self.model(vertex=raw)
    def test_added_interface_refused(self):
        with self.assertRaisesRegex(ValueError,'interface'):self.model(vertex=self.vertex.replace(b'in vec3 Position;',b'in vec3 Position;\nin vec4 Other;'))
    def test_whitespace_version_is_translated_without_changing_main(self):
        v=self.vertex.replace(b'#version 150',b'#  version\t150')
        m=self.model(vertex=v);self.assertIn('#version 450',m['stages']['vertex']);self.assertEqual(S.main_tokens(m['stages']['vertex']),S.main_tokens(v.decode()))
    def test_forged_quad_contract_refused(self):
        c=copy.deepcopy(self.contract);c['indices']=[0,1,2]
        with self.assertRaisesRegex(ValueError,'contract'):self.model(contract=c)
    def replace_code_byte(self,raw,slot,pc,value):
        source=self.IR.Source(raw);b=source.code(source.methods[slot])['bytes'];self.assertEqual(raw.count(b),1)
        pos=raw.index(b)+pc;return raw[:pos]+bytes([value])+raw[pos+1:]
    def test_changed_original_quad_order_refused(self):
        raw=self.replace_code_byte(self.raws[0],17,91,12)
        with self.assertRaisesRegex(ValueError,'quad order'):S.draw_contract(raw,17,*self.raws[1:])
    def test_changed_original_float_component_count_refused(self):
        source=self.IR.Source(self.raws[2]);slot=next(i for i,m in enumerate(source.methods)if m['name']=='<clinit>')
        raws=list(self.raws);raws[2]=self.replace_code_byte(raws[2],slot,28,7)
        with self.assertRaisesRegex(ValueError,'float3'):S.draw_contract(raws[0],17,*raws[1:])
    def test_non_draw_method_is_not_admitted(self):
        with self.assertRaisesRegex(ValueError,'blit method'):S.draw_contract(self.raws[0],0,*self.raws[1:])
    def test_non_quad_mode_is_not_mislabeled_quad(self):
        source=self.IR.Source(self.raws[0]);body=source.code(source.methods[17])['bytes'];cp=int.from_bytes(body[79:81],'big')
        raw=self.raws[0];member=source.member(cp);self.assertEqual(member['name'],'h')
        # Replace the existing CP field-name UTF8 h by a different SAME-SIZE
        # mode name; neither Code boundaries nor a synthetic mode ID is used.
        _,(_,signature)=source.cp[cp];_,(name_index,_)=source.cp[signature]
        self.assertEqual(source.text(name_index),'h')
        old=b'\x01\x00\x01h';self.assertEqual(raw.count(old),1);changed=raw.replace(old,b'\x01\x00\x01e')
        with self.assertRaisesRegex(ValueError,'QUADS'):S.draw_contract(changed,17,*self.raws[1:])
    def test_wrong_jar_identity_rejected_before_output_creation(self):
        output=ROOT/'.boom'/('shader-rejected-'+uuid.uuid4().hex)
        with self.assertRaisesRegex(ValueError,'jar changed'):S.build(jar=OPTIONS.jar,expected_jar_sha256='00'*32,
            draw_class='ezv',draw_slot=17,format_class='fbg',element_class='fbo',type_class='fbo$a',mode_class='fbn$c',compiler='unused',output=output)
        self.assertFalse(output.exists())
    def test_unsafe_class_resource_path_refused(self):
        output=ROOT/'.boom'/('shader-rejected-'+uuid.uuid4().hex)
        with self.assertRaisesRegex(ValueError,'class name'):S.build(jar=OPTIONS.jar,expected_jar_sha256=OPTIONS.expected_jar_sha256,
            draw_class='../ezv',draw_slot=17,format_class='fbg',element_class='fbo',type_class='fbo$a',mode_class='fbn$c',compiler='unused',output=output)
        self.assertFalse(output.exists())
class OriginalSPIRVInterfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OPTIONS.spirv_manifest is None:raise unittest.SkipTest('Supply --spirv-manifest to check actual generated modules and pure byte counterexamples')
        manifest=json.loads(OPTIONS.spirv_manifest.read_text());cls.modules={}
        for unit in manifest['units']:
            r=unit['SPIRV'];raw=Path(r['path']).read_bytes();S.check(S.digest(raw)==r['digest'],'SPIR-V test artifact changed')
            cls.modules[unit['stage']]=raw
    def words(self,stage):return list(struct.unpack('<'+'I'*(len(self.modules[stage])//4),self.modules[stage]))
    def instruction(self,w,op):
        p=5
        while p<len(w):
            n=w[p]>>16
            if w[p]&65535==op:return p,n
            p+=n
        self.fail('Original instruction missing: '+str(op))
    def rejected(self,w,stage,pattern=None):
        with self.assertRaisesRegex(ValueError,pattern or'.'):S.reflect_spirv(struct.pack('<'+'I'*len(w),*w),stage)
    def test_actual_modules_have_closed_source_interface(self):
        for stage,raw in self.modules.items():
            r=S.reflect_spirv(raw,stage);self.assertTrue(r['source_interface_closed']);self.assertFalse(r['independent_validation'])
            self.assertEqual(len(r['entry']['interfaces']),3)
        self.assertEqual(S.reflect_spirv(self.modules['vertex'],'vertex')['builtins'][0]['members'],['Position','PointSize','ClipDistance[1]','CullDistance[1]'])
    def test_removing_entry_interface_never_hides_global(self):
        for stage in self.modules:
            w=self.words(stage);p,n=self.instruction(w,15);del w[p+n-1];w[p]=((n-1)<<16)|15;self.rejected(w,stage,'interface ID list')
    def test_duplicate_entry_interface_rejected(self):
        w=self.words('fragment');p,n=self.instruction(w,15);w[p+n-1]=w[p+n-2];self.rejected(w,'fragment','Duplicate entry')
    def test_entry_cannot_name_type_instead_of_function(self):
        w=self.words('vertex');p,_=self.instruction(w,15);t,_=self.instruction(w,22);w[p+2]=w[t+1];self.rejected(w,'vertex','actual function')
    def test_interface_cannot_name_a_type_instead_of_global(self):
        w=self.words('vertex');p,n=self.instruction(w,15);t,_=self.instruction(w,22);w[p+n-1]=w[t+1];self.rejected(w,'vertex','interface ID list')
    def test_sampled_image_is_exact_2D_not_cube_or_array_or_MS(self):
        for offset,value in[(3,3),(4,1),(4,2),(5,1),(6,1),(7,2),(8,1)]:
            w=self.words('fragment');p,_=self.instruction(w,25);w[p+offset]=value;self.rejected(w,'fragment','2D sampled image')
    def test_sampled_image_inner_type_cannot_be_float_scalar(self):
        w=self.words('fragment');p,_=self.instruction(w,27);t,_=self.instruction(w,22);w[p+2]=w[t+1];self.rejected(w,'fragment','2D sampled image')
    def test_builtin_position_cannot_turn_into_another_builtin(self):
        w=self.words('vertex');p,_=self.instruction(w,72);self.assertEqual(w[p+3],11);w[p+4]=7;self.rejected(w,'vertex','BuiltIn member')
    def test_builtin_position_must_remain_float32_vec4(self):
        w=self.words('vertex');p,_=self.instruction(w,30);t,_=self.instruction(w,22);w[p+2]=w[t+1];self.rejected(w,'vertex','builtin types')
    def test_variable_pointer_storage_must_match(self):
        w=self.words('fragment');p,_=self.instruction(w,32);w[p+2]=0 if w[p+2]!=0 else 3;self.rejected(w,'fragment','storage class')
    def test_extra_source_global_not_accepted_even_if_unreferenced(self):
        w=self.words('fragment');p,n=self.instruction(w,59);op=list(w[p:p+n]);op[2]=w[3];w[3]+=1;w+=op
        self.rejected(w,'fragment','interface ID list')
    def test_main_function_parameters_not_accepted(self):
        w=self.words('vertex');p,n=self.instruction(w,33);t,_=self.instruction(w,22);w[p+n:p+n]=[w[t+1]];w[p]=((n+1)<<16)|33
        self.rejected(w,'vertex','without parameters')
if __name__=='__main__':
    p=argparse.ArgumentParser(add_help=False);p.add_argument('--jar',type=Path);p.add_argument('--expected-jar-sha256');p.add_argument('--spirv-manifest',type=Path)
    OPTIONS,rest=p.parse_known_args();unittest.main(argv=[__file__,*rest])
