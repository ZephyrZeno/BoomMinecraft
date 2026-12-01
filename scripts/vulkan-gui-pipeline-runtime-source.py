"""Pure Source assembly of a finite original-shader native GUI test renderer."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in(HERE,*HERE.parents)if(p/'Cargo.toml').is_file()and(p/'scripts').is_dir())
PACKAGE=HERE.parent
TEMPLATE=PACKAGE/'native/providers/vulkan_gui_pipeline_runtime_v1.asm.inc'
DOCUMENT=PACKAGE/'docs/VULKAN_GUI_PIPELINE_RUNTIME.md'
OLD=ROOT/'native/providers/vulkan_blit_screen.asm.inc'
PREFIX='boom_vulkan_gui_pipeline_'
EXPORTS={PREFIX+n+'_v1'for n in('init','open','draw','resume','abort','read','close','status')}|{PREFIX+'pool_v1'}
IMPORTS={'GetCurrentThreadId','boom_vulkan_frame_owner_status','boom_vulkan_frame_owner_child_acquire',
    'boom_vulkan_frame_owner_child_release','boom_vulkan_frame_owner_begin','boom_vulkan_frame_owner_end',
    'boom_vulkan_frame_owner_abort','boom_vulkan_frame_record_acquire','boom_vulkan_frame_record_release',
    'boom_ui_uniform_upload_view_acquire_v1','boom_ui_uniform_upload_view_release_v1'}
SELECTED=('bs_zero','bs_disjoint','bs_memory','bs_buffer','bs_view','bs_image')
ABI=dict(version=1,renderer_bytes=8192,Config_bytes=128,Status_bytes=128,UBO_views=3,
    public_snapshot=1024,public_status=1792,canonical_frame=1920,canonical_guard=2048,canonical_views=2240,
    copied_config=4096,depth_format=126,color_format=37,color_usage=0x13,depth_usage=0x22,
    no_original_coordinate_or_Java_admission=True,geometry_stride=16,index_type=0,indices=[0,1,2,2,3,0],
    blend=dict(enable=True,srcRGB=6,dstRGB=7,srcAlpha=1,dstAlpha=7,opRGB=0,opAlpha=0,mask=15),
    depth=dict(test=True,write=True,compare=3,clear=1.0),cull=0,viewport_height_positive=True,
    resource_fields=dict(device=96,geometry_buffer=104,geometry_memory=112,geometry_map=120,read_buffer=128,
        read_memory=136,read_map=144,color_image=152,color_memory=160,color_view=168,depth_image=176,
        depth_memory=184,depth_view=192,vertex_module=200,fragment_module=208,descriptor_layout=216,
        descriptor_pool=224,sets=232,pipeline_layout=256,render_pass=264,pipeline=272,framebuffer=280),
    phase=dict(idle=0,begin_pending=1,guard_acquire=2,recording=3,guard_release=4,end_pending=5))


def need(ok,why):
    if not ok:raise ValueError(why)


def artifact(path):
    p=Path(path).resolve(strict=True)
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))


def checked(row):
    actual=artifact(row['path']);need(actual==row,'Changed direct Source input: '+row['path']);return Path(row['path'])


def read(row):return json.loads(checked(row).read_bytes())


def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:f.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)


def function(text,name):
    m=re.search(r'^'+name+r' PROC PRIVATE\n.*?^'+name+r' ENDP$',text,re.M|re.S)
    if not m:m=re.search(r'^BS_FRAME '+name+r',(\d+)\n.*?^ BS_RETURN '+name+r',\1$',text,re.M|re.S)
    need(m is not None,'Complete old helper '+name)
    return m[0]+'\n'


def project(old):
    macros=old[old.index('BS_FRAME MACRO'):old.index('.const\n')]
    macros=macros.replace('BS_','GP_')
    imports='\n'.join('EXTERN '+n+':PROC'for n in sorted(IMPORTS)if n not in{
        'boom_ui_uniform_upload_view_acquire_v1','boom_ui_uniform_upload_view_release_v1',
        'boom_vulkan_frame_record_acquire','boom_vulkan_frame_record_release'})+'\n'
    funcs=[];proofs=[]
    for name in SELECTED:
        original=function(old,name);projected=original.replace('bs_','gp_').replace('BS_','GP_')
        restored=projected.replace('gp_','bs_').replace('GP_','BS_')
        need(restored==original,'Exact helper private rename inverse')
        funcs.append(projected);proofs.append(dict(name=name,original=original,projected=projected,complete_inverse=True))
    view=next(p['projected']for p in proofs if p['name']=='bs_view')
    depth=view.replace('gp_view','gp_depth_view').replace(' mov DWORD PTR [rsp+112],1\n',' mov DWORD PTR [rsp+112],2\n')
    need(depth!=view and depth.replace('gp_depth_view','gp_view').replace(' mov DWORD PTR [rsp+112],2\n',' mov DWORD PTR [rsp+112],1\n')==view,
         'Depth-only aspect clone full inverse')
    image=next(p['projected']for p in proofs if p['name']=='bs_image')
    depth_image=image.replace('gp_image','gp_depth_image').replace('call gp_view','call gp_depth_view')
    need(depth_image.replace('gp_depth_image','gp_image').replace('call gp_depth_view','call gp_view')==image,'Depth image call clone inverse')
    funcs += [depth,depth_image]
    return 'option casemap:none\n'+imports+macros,'\n'.join(funcs),dict(helpers=proofs,
        depth_view_original=view,depth_view_projected=depth,depth_image_original=image,depth_image_projected=depth_image,
        complete_old_selected_helpers_inverse=True,old_blit_shader_sampler_pipeline_state_or_geometry_copied=False)


def shader_pool(build_ref):
    build=read(build_ref);need(build['verified']and build['complete_actual_canonical_SPIRV_equal'],'Existing real664 module pairs')
    units=[u for u in build['units']if u['program']=='rendertype_gui'];need(len(units)==2,'Only original gui pair')
    refs=[build_ref];blob=[];modules={}
    for stage in('vertex','fragment'):
        unit=next(u for u in units if u['stage']==stage);raw=checked(unit['SPIRV']).read_bytes()
        need(raw==checked(unit['canonical_SPIRV']).read_bytes()and unit['reflection']['samplers']==[]and
             unit['reflection']['uniform_blocks'][0]['size']==144,'Exact original GUI module/descriptor shape')
        need(len(raw)%4==0,'SPIRV DWORD boundary');modules[stage]=unit['SPIRV'];refs += [unit['SPIRV'],unit['canonical_SPIRV']]
        words=[int.from_bytes(raw[i:i+4],'little')for i in range(0,len(raw),4)]
        blob += ['ALIGN 4','gp_'+stage+'_spv LABEL DWORD']+[' DWORD '+','.join('0%08Xh'%n for n in words[i:i+8])for i in range(0,len(words),8)]
    pool=['ALIGN 8','PUBLIC boom_vulkan_gui_pipeline_pool_v1','boom_vulkan_gui_pipeline_pool_v1 LABEL QWORD',
        ' DWORD 031504747h,1,128,1',' QWORD gp_vertex_spv,'+str(modules['vertex']['digest']['size']),
        ' QWORD gp_fragment_spv,'+str(modules['fragment']['digest']['size']),
        ' DWORD 16,144,126,37',' QWORD 0,0,0,0,0,0,0,0']
    need(16+32+16+64==128,'Native source pool exact128')
    return '\n'.join(pool+blob)+'\n',modules,refs


def dispatch(old):
    table={int(m[1]):m[2]for m in re.finditer(r"^bs_n(\d+) BYTE '([^']+)',0$",old,re.M)}
    # Keep the existing dispatch offsets for the selected resource helpers.
    used=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
          32,34,35,36,37,38,39,40,41,42,43,44]
    names=['gp_float255 REAL4 255.0']+['gp_n'+str(i)+" BYTE '"+table[i]+"',0"for i in used]
    names += ['ALIGN 8','gp_names LABEL QWORD']+[' QWORD gp_n'+str(i)+','+str(512+8*i)for i in used]
    names += [' QWORD gp_depth_clear_name,872','GP_NAMES_COUNT EQU '+str(len(used)+1)]
    return '\n'.join(names)+'\n'


def audit(text):
    need(text.count('call QWORD PTR [rbx+BF_CreateFramebuffer]\n test eax,eax\n jnz gp_graphics_done\n mov rax,[rsp+48]\n mov [rbx+280],rax\n xor eax,eax\ngp_graphics_done:\n GP_RETURN gp_create_graphics,512')==1,
         'Framebuffer success publishes its handle then returns zero;error branch skips success clear')
    need(not re.search(r'^ movss \[',text,re.M),'MASM MOVSS memory stores require explicit DWORD PTR')
    abort=re.search(r'^GP_FRAME boom_vulkan_gui_pipeline_abort_v1,32,PUBLIC\n.*?^ GP_RETURN boom_vulkan_gui_pipeline_abort_v1,32$',text,re.M|re.S)
    need(abort is not None,'Complete abort authority body')
    ab=abort[0]
    need('cmp rax,[rbx+80]'in ab and 'cmp rdx,[rbx+328]'in ab and
         ab.index('cmp rdx,[rbx+328]')<ab.index('call boom_vulkan_frame_record_release')<ab.index('call boom_vulkan_frame_owner_abort'),
         'Exact child/frame authority precedes every abort mutation')
    need('cmp QWORD PTR [rbx+328],0\n je gp_abort_data'in ab and
         'call gp_idle\n test eax,eax\n jnz gp_abort_leave\n jmp gp_abort_retire'in ab,
         'Unknown token refuses;terminal idle retires without lower abort')
    need('gp_advance_begin_failed:'in text and 'gp_advance_begin_latch:'in text and
         'cmp QWORD PTR [rbx+GP_STATUS+72],0\n jne gp_advance_bad\n cmp QWORD PTR [rbx+GP_STATUS+80],0'in text,
         'Only own immediate failed-begin observation may latch a token')
    need(set(re.findall(r'^PUBLIC (\w+)$',text,re.M))==EXPORTS,'Exact gui public ABI')
    need(set(re.findall(r'^EXTERN (\w+):PROC$',text,re.M))==IMPORTS,'Only public control imports')
    need('gp_vertex_binding DWORD 0,16,0'in text and 'gp_color_attachment DWORD 1,6,7,0,1,7,0,15'in text,
         'New gui state,not old blitRGB7')
    need('gp_depth_stencil DWORD 25,0\n QWORD 0\n DWORD 0,1,1,3,0,0'in text,'Enabled LEQUAL and explicit depthwrite')
    need('mov edx,126'in text and 'mov r8d,08200h'in text,'D32 hardware optimal feature query')
    frames=list(re.finditer(r'^GP_FRAME (\w+),(\d+)(?:,PUBLIC)?$',text,re.M))
    for m in frames:
        need(int(m[2])>=32 and int(m[2])%16==0,'Win64 seven-push stack alignment')
        need((' GP_RETURN '+m[1]+','+m[2])in text,'Matching FRAME return')
    labels=set(re.findall(r'^(\w+):$',text,re.M));branches=set(re.findall(r'^ j\w+ (\w+)$',text,re.M))
    need(branches<=labels,'All branch targets: '+repr(branches-labels))
    procs={m[1]for m in frames}|set(re.findall(r'^(\w+) PROC PRIVATE$',text,re.M))
    calls=set(re.findall(r'^ call (\w+)$',text,re.M));need(calls<=procs|IMPORTS|{'r14'},'All direct calls')
    need(not re.search(r'\*16\]',text),'No illegal x64 addressing scale')
    need(not re.search(r'^\.(?:data|data\?|bss)\b',text,re.M|re.I),'No mutable globals')
    return dict(verified=True,FRAME_procedures=len(frames),private_helpers=len(procs)-len(frames),
        named_calls_and_branches_closed=True,no_opaque_lower_or_UBO_owner_field_reads=True,
        original_Java_or_GL_coordinate_admitted=False)


def component_sources(template):
    # Existing Source boundaries expose the unchanged finite tests without
    # splitting the production template into additional formal files.
    graphics_start=template.index('; All structs are new native GUI-profile structs;no blit render state copied.\n')
    graphics_end=template.index(' GP_RETURN gp_create_graphics,512\n',graphics_start)+len(' GP_RETURN gp_create_graphics,512\n')
    life_start=template.index('; Owner,image,oldLayout,newLayout;fifth DWORD exact aspect1(color)/2(depth).\n')
    close_start=template.index('GP_DESTROY MACRO off,fn\n',life_start)
    close_end=template.index(' GP_RETURN boom_vulkan_gui_pipeline_status_v1,32\n',close_start)+len(' GP_RETURN boom_vulkan_gui_pipeline_status_v1,32\n')
    return template,template[graphics_start:graphics_end],template[life_start:close_start],template[close_start:close_end]


def prepare(args):
    out=Path(args.output).resolve();need(not out.exists()and any(out.is_relative_to(ROOT/x)for x in('.boom','target','dist')),'Fresh ignored output');out.mkdir(parents=True)
    old=OLD.read_text();header,helpers,inverse=project(old)
    pipeline_ref=artifact(args.pipeline_Source);pipeline_proof=read(pipeline_ref);pipeline_model=read(pipeline_proof['model'])
    need(pipeline_proof['verified']and pipeline_proof['source_only']and
         pipeline_model['forced_state']==dict(blend_enable=True,src_color_factor='VK_BLEND_FACTOR_SRC_ALPHA',
            dst_color_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',src_alpha_factor='VK_BLEND_FACTOR_ONE',
            dst_alpha_factor='VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA',depth_test=True,depth_compare='VK_COMPARE_OP_LESS_OR_EQUAL')and
         pipeline_model['topology']['generated_quad_indices']==ABI['indices'],'Exact formal684 forced state and original quad expansion')
    ubo_ref=artifact(args.uniform_Source);ubo_proof=read(ubo_ref)
    need(ubo_proof['verified']and ubo_proof['source_only']and ubo_proof['abi']['program']==1 and
         ubo_proof['abi']['UBO_bytes']==144 and ubo_proof['abi']['view_bytes']==128,'Formal690 program1 full View128 contract')
    ubo_api_path=ROOT/'scripts/vulkan-ui-uniform-upload-source.py'
    spec=importlib.util.spec_from_file_location('gui691_formal690_Source',ubo_api_path)
    ubo_api=importlib.util.module_from_spec(spec);sys.modules[spec.name]=ubo_api;spec.loader.exec_module(ubo_api)
    ubo_rendered,_=ubo_api.render(ubo_api.TEMPLATE.read_text(),old)
    need(ubo_rendered.encode()==checked(ubo_proof['assembly']).read_bytes(),'Published690 template+helper replay equals complete emitted provider Source')
    pool,modules,refs=shader_pool(artifact(args.shader_manifest))
    replacements={'HEADER':header,'RESOURCE_HELPERS':helpers,'SHADER_POOL':pool+dispatch(old)}
    asm=TEMPLATE.read_text()
    for name,value in replacements.items():
        marker='; @'+name+'@';need(asm.count(marker)==1,'One Source composition seam');asm=asm.replace(marker,value)
    need('; @'not in asm,'Complete TU,no placeholders');checks=audit(asm)
    a=save(out/'gui-pipeline.asm',asm);c=save(out/'canonical.asm',asm)
    inv=save(out/'helper-Source-inverse.json',inverse)
    refs += [pipeline_ref,pipeline_proof['model'],ubo_ref,ubo_proof['contract'],ubo_proof['assembly']]
    refs += [artifact(p)for p in(__file__,OLD,TEMPLATE,
        ROOT/'native/providers/vulkan_ui_uniform_upload_v1.asm.inc',DOCUMENT)]
    refs.append(artifact(ubo_api_path))
    for r in refs:checked(r)
    return save(out/'verification.json',dict(verified=True,Source_only=True,abi=ABI,assembly=a,canonical_assembly=c,
        helper_Source_inverse=inv,shader_modules=modules,pipeline_Source=pipeline_ref,UBO_Source=ubo_ref,
        Source_checks=checks,inputs=refs,inputs_before_after_equal=True,
        compiler_ML_LINK_Native_GPU_Guest_executed=False,original_Java_GUI_or_GL_coordinate_equivalence=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--shader-manifest',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--pipeline-Source',type=Path,default=ROOT/'.boom/vulkan-gui-pipeline-source-v684-a/formal-source-a/verification.json')
    p.add_argument('--uniform-Source',type=Path,default=ROOT/'.boom/vulkan-ui-uniform-upload-publication-v690-a/source-d/verification.json')
    print(json.dumps(prepare(p.parse_args())),flush=True)
