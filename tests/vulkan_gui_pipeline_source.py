"""Finite original GUI Source/explicit logical-state tests; no native execution."""
from pathlib import Path
import argparse
import copy
import importlib.util
import io
import json
import sys
import unittest
import zipfile

sys.dont_write_bytecode=True
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())
path=Path(__file__).resolve().parents[1]/'scripts/vulkan-gui-pipeline-source.py'
if not path.is_file():
    path=ROOT/'scripts/vulkan-gui-pipeline-source.py'
spec=importlib.util.spec_from_file_location('gui_pipeline_Source_tests_API',path)
A=importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
ARGS=None
NEGATIVES=[]


def inherited(epoch='original-pack'):
    # Explicit controlled logical state, not observed Java/GL/Vulkan state.
    return dict(color_blend_op='ADD',alpha_blend_op='ADD',color_write_mask=[True,True,True,True],
        depth_write=True,cull_enable=True,cull_face='BACK',front_face='CCW',logic_op_enable=False,
        stencil_test=False,primitive_restart=False,viewport=[0,0,800,600],
        scissor=dict(enabled=False,rectangle=[0,0,800,600]),resource_epoch=epoch,
        state_epoch=1,draw_sequence=1,replay_thread_verified=True)


class GuiPipelineSource(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with zipfile.ZipFile(ARGS.client_jar) as archive:
            cls.classes={n:archive.read(n+'.class') for n in A.CLASS_IDENTITIES}
        cls.shader=json.loads(ARGS.shader_model.read_bytes())
        cls.uniform=json.loads(ARGS.uniform_adapter_model.read_bytes())
        cls.model=A.project(cls.classes,cls.shader,cls.uniform)

    def rejects(self,label,operation):
        with self.assertRaises((ValueError,KeyError,TypeError,AssertionError)):
            operation()
        NEGATIVES.append(label)

    def test_gui_forces_blend_and_LEQUAL_not_blit_state(self):
        m=self.model
        self.assertTrue(m['forced_state']['blend_enable'])
        self.assertTrue(m['forced_state']['depth_test'])
        self.assertEqual(m['forced_state']['depth_compare'],'VK_COMPARE_OP_LESS_OR_EQUAL')
        self.assertEqual(m['forced_state']['src_alpha_factor'],'VK_BLEND_FACTOR_ONE')
        self.assertEqual(m['forced_state']['dst_alpha_factor'],'VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA')
        self.assertEqual(m['program']['vertex_stride'],16)
        self.assertEqual(m['program']['std140_bytes'],144)
        self.assertEqual(m['program']['samplers'],[])
        self.assertIn('Destination RGB and alpha',m['target_requirements']['color_LOAD'])

    def test_true_default_shards_preserve_masks_and_cull(self):
        for name in ('cull_setup','mask_setup'):
            self.assertTrue(any(i['opcode'] in (153,154) for i in self.model['Source_proofs'][name]['instructions']))
        self.assertEqual(A.static_effects(A.I.Source(self.classes['gfg$c']),2,{0:1}),[])
        self.assertEqual(A.static_effects(A.I.Source(self.classes['gfg$q']),3,{0:1,1:1}),[])
        # Other concrete branch genuinely emits a symbolic disable command.
        disabled=A.static_effects(A.I.Source(self.classes['gfg$c']),2,{0:0})
        self.assertEqual([e['member']['name'] for e in disabled],['disableCull'])

    def test_RGBA_and_RGB_masks_follow_explicit_prior_state(self):
        x=inherited()
        self.assertEqual(A.resolve_reference(self.model,x)['reference_state']['color_write_mask'],15)
        x['color_write_mask'][3]=False
        self.assertEqual(A.resolve_reference(self.model,x)['reference_state']['color_write_mask'],7)
        self.assertEqual(x['color_write_mask'],[True,True,True,False])

    def test_depth_write_and_cull_can_remain_disabled(self):
        x=inherited();x['depth_write']=False;x['cull_enable']=False
        r=A.resolve_reference(self.model,x)
        self.assertFalse(r['reference_state']['depth_write'])
        self.assertEqual(r['reference_state']['cull_mode'],'VK_CULL_MODE_NONE')
        self.assertTrue(r['reference_state']['depth_test'])
        self.assertFalse(r['GPU_coordinate_state_resolved'])

    def test_missing_inherited_state_has_no_defaults(self):
        for name in inherited():
            bad=inherited();bad.pop(name)
            self.rejects('missing_'+name,lambda bad=bad:A.resolve_reference(self.model,bad))

    def test_unsupported_or_bad_typed_state_rejected(self):
        changes=[('depth_write',1),('cull_enable',None),('primitive_restart',True),
                 ('logic_op_enable',True),('stencil_test',True),('color_blend_op','MIN'),
                 ('alpha_blend_op','SUBTRACT'),('front_face','inferred'),('cull_face','FRONT'),
                 ('color_write_mask',[1,1,1,1]),('color_write_mask',[True]*3),
                 ('state_epoch',0),('draw_sequence',True),('replay_thread_verified',False),
                 ('viewport',[0,0,0,200]),('viewport',[0,0,800.0,600]),
                 ('scissor',dict(enabled=True,rectangle=[0,0,-1,4]))]
        for key,value in changes:
            bad=inherited();bad[key]=value
            self.rejects('bad_'+key+'_'+repr(value),lambda bad=bad:A.resolve_reference(self.model,bad))

    def test_original_Class_and_upstream_Source_mutations_rejected(self):
        bad=dict(self.classes);blob=bad['gfg$d'];bad['gfg$d']=blob[:-1]+bytes([blob[-1]^1])
        self.rejects('changed_depth_Class',lambda:A.project(bad,self.shader,self.uniform))
        bad=dict(self.classes);bad.pop('gfh')
        self.rejects('missing_RenderType',lambda:A.project(bad,self.shader,self.uniform))
        bad=copy.deepcopy(self.shader);bad['programs']['rendertype_gui']['uniform_block']['size']=192
        self.rejects('changed_GUI_interface',lambda:A.project(self.classes,bad,self.uniform))
        bad=copy.deepcopy(self.uniform);bad['matrix']['transpose']=True
        self.rejects('changed_upstream_matrix_policy',lambda:A.project(self.classes,self.shader,bad))
        self.rejects('wrong_profile',lambda:A.project(self.classes,self.shader,self.uniform,profile='blit_screen'))
        self.rejects('unadmitted_transform',lambda:A.project(self.classes,self.shader,self.uniform,transform_chain=[dict(id='rewrite')]))

    def test_rehashed_model_cannot_change_forced_state_or_claim_ready(self):
        for key,value in [('depth_test',False),('src_alpha_factor','VK_BLEND_FACTOR_ZERO')]:
            bad=copy.deepcopy(self.model);bad['forced_state'][key]=value;bad.pop('cache_key');bad['cache_key']=A.canonical(bad)
            self.rejects('rehash_'+key,lambda bad=bad:A.resolve_reference(bad,inherited()))
        bad=copy.deepcopy(self.model);bad['AOT_callbacks_available']=True;bad.pop('cache_key');bad['cache_key']=A.canonical(bad)
        self.rejects('fake_AOT_ready',lambda:A.resolve_reference(bad,inherited()))

    def test_reload_epoch_changes_key_and_rejects_stale_state(self):
        reloaded=A.project(self.classes,self.shader,self.uniform,resource_epoch='controlled-reload-2')
        self.assertNotEqual(reloaded['cache_key'],self.model['cache_key'])
        self.assertEqual(reloaded['Source_proofs'],self.model['Source_proofs'])
        self.rejects('stale_reload_epoch',lambda:A.resolve_reference(reloaded,inherited()))
        r=A.resolve_reference(reloaded,inherited('controlled-reload-2'))
        self.assertFalse(r['Vulkan_pipeline_created'])

    def test_quad_indices_come_from_real_original_generator(self):
        self.assertEqual(self.model['topology']['generated_quad_indices'],[0,1,2,2,3,0])
        self.assertEqual(self.model['topology']['Vulkan'],'VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST')
        gen=self.model['Source_proofs']['index_generator']
        self.assertEqual(gen['name'],'lambda$static$0')
        self.assertEqual(len([i for i in gen['instructions'] if i['opcode']==185]),6)
        self.assertNotEqual(gen['owner'],'gfh')

    def test_scissor_formula_uses_actual_getter_values_and_narrowing(self):
        # Explicit fms left,bottom,width,height values; no guessed bottom formula.
        r=A.scissor_reference(self.model,[-3,8,5,7],101,1.5)
        self.assertEqual(r['raw_GL_rectangle'],[-4,89,7,10])
        self.assertFalse(r['Vulkan_coordinates_resolved'])
        r=A.scissor_reference(self.model,[1,4,-5,0],20,1.0)
        self.assertEqual(r['raw_GL_rectangle'],[1,16,0,0])
        self.assertEqual(A.java_d2i(float('nan')),0)
        self.assertEqual(A.java_d2i(float('inf')),2147483647)
        self.assertEqual(A.java_d2i(-float('inf')),-2147483648)
        self.assertEqual(A.java_d2i(-4.9),-4)

    def test_scissor_flush_and_no_unproved_viewport_transform(self):
        proof=self.model['Source_proofs']['scissor']['instructions']
        self.assertEqual(next(i for i in proof if i['opcode']==182)['PC'],1)
        calls=[(i['PC'],i['symbol']['Method']['name']) for i in proof if i['opcode']==184
               and i['symbol']['Method']['owner']==A.RS]
        self.assertEqual(calls,[(89,'enableScissor'),(95,'disableScissor')])
        self.assertFalse(self.model['coordinate_boundary']['pipeline_admitted'])
        self.assertFalse(self.model['coordinate_boundary']['matrix_modified'])
        x=inherited();x['scissor']=dict(enabled=True,rectangle=[3,7,0,10])
        self.assertEqual(A.resolve_reference(self.model,x)['raw_GL_scissor']['rectangle'],[3,7,0,10])

    def test_original_inputs_and_logical_arguments_remain_unchanged(self):
        classes=dict(self.classes);sh=copy.deepcopy(self.shader);un=copy.deepcopy(self.uniform)
        x=inherited();before=copy.deepcopy(x)
        A.resolve_reference(self.model,x)
        self.assertEqual(before,x)
        # This is a finite18-Class Source pass, not a runtime19 projection.
        m=A.project(classes,sh,un)
        self.assertEqual(m,self.model)
        self.assertEqual(classes,self.classes);self.assertEqual(sh,self.shader);self.assertEqual(un,self.uniform)

    def test_no_source_result_grants_runtime_or_target_readiness(self):
        for key in ('actual_Class_domain','AOT_callbacks_available','ASM_generated','Vulkan_pipeline_created','original_Java_adapter','full_game_ready'):
            self.assertIs(self.model[key],False)
        self.assertIn('no per-GUI fresh depth clear',self.model['target_requirements']['depth_LOAD'])
        self.assertEqual(self.model['program']['uniform667_local_ID'],1)
        self.assertFalse(A.resolve_reference(self.model,inherited())['runtime_journal_authenticated'])


def main():
    global ARGS
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--client-jar',type=Path,required=True)
    p.add_argument('--shader-model',type=Path,required=True)
    p.add_argument('--uniform-adapter-model',type=Path,required=True)
    p.add_argument('--receipt',type=Path,required=True)
    ARGS=p.parse_args()
    A.check(not ARGS.receipt.exists() and any(ARGS.receipt.resolve().is_relative_to(ROOT/n) for n in ('.boom','target','dist')),'Fresh ignored test receipt')
    inputs=[A.artifact(f) for f in (ARGS.client_jar,ARGS.shader_model,ARGS.uniform_adapter_model,__file__,A.__file__,A.S.__file__,A.I.__file__)]
    A.check(inputs[0]['digest']['sha256']==A.CLIENT_JAR_SHA256,'Locked original client JAR')
    outcomes=[]
    class Result(unittest.TextTestResult):
        def addSuccess(self,test):
            outcomes.append(dict(case=test._testMethodName,passed=True));super().addSuccess(test)
    log=io.StringIO()
    result=unittest.TextTestRunner(stream=log,verbosity=2,resultclass=Result).run(unittest.defaultTestLoader.loadTestsFromTestCase(GuiPipelineSource))
    for item in inputs:
        A.check(A.artifact(item['path'])==item,'Input changed during Source tests')
    proof=dict(verified=result.wasSuccessful(),source_only=True,profile=A.PROFILE,test_groups=result.testsRun,
        rejected_cases=len(NEGATIVES),rejections=NEGATIVES,cases=outcomes,log=log.getvalue(),
        original_client_Class_and_Code_inputs=True,logical_replay_values_are_controlled=True,
        inputs=inputs,inputs_before_after_equal=True,actual_Class_domain=False,
        ASM_ML_LINK_Native_GPU_Guest_Git=False,original_Java_adapter=False,full_game_ready=False)
    with ARGS.receipt.open('x',encoding='utf8',newline='\n') as stream:
        json.dump(proof,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=proof['verified'],groups=result.testsRun,rejections=len(NEGATIVES),receipt=A.artifact(ARGS.receipt))))
    if not result.wasSuccessful():
        print(log.getvalue());raise SystemExit(1)


if __name__=='__main__':
    main()
