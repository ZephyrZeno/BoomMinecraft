"""Pure source-bound client-window gateway model/ASM; no implicit Java callback."""
from pathlib import Path
import hashlib
import importlib.util
import re

ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/client_window_gateway.asm.inc'
OWNER='boom_client_window_gateway_owner'
ROOTS='boom_client_window_callback_roots'
POOL='boom_client_window_gateway_pool'
ROW_BYTES=32
OS_KIND_MASK=60  # position,size,framebuffer,focus; others explicitly unavailable.
KINDS=('Error','Monitor','WindowPos','WindowSize','FramebufferSize','WindowFocus','CursorEnter','Key','CharMods','CursorPos','MouseButton','Scroll','Drop')
DESCRIPTORS=('(IJ)V','(JI)V','(JII)V','(JII)V','(JII)V','(JZ)V','(JZ)V','(JIIII)V','(JII)V','(JDD)V','(JIII)V','(JDD)V','(JIJ)V')
ARGCOUNTS={1:0,2:1,3:1,4:2,5:3,6:1,7:2,8:1,9:2,10:1,11:2,12:3,13:0,14:1,15:0,22:2}
EXPORTS={OWNER,ROOTS,'boom_client_window_callback_span','boom_client_window_gateway_init','boom_client_window_gateway_call',
 'boom_client_window_gateway_roots_begin','boom_client_window_gateway_roots_end','boom_client_window_subclass'}
def check(value,message):
    if not value:raise ValueError(message)
def symbol(value):
    check(type(value)is str and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',value),'Native source symbol required');return value
def parser():
    sp=importlib.util.spec_from_file_location('client_window_source_original_IR',ROOT/'scripts/verify-translation-ir.py')
    m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m

def callback_kind(class_row,raw):
    """Bind the real public abstract invoke declaration; never call that UID."""
    name=class_row['name'];names=['org/lwjgl/glfw/GLFW'+n+'CallbackI'for n in KINDS]
    check(name in names,'Unsupported callback interface source')
    kind=names.index(name)+1
    sha=hashlib.sha256(raw).hexdigest();check(sha==class_row['origin']['sha256'],'Callback Class identity changed')
    src=parser().Source(raw);check(src.name==name,'Callback Class name changed')
    check(src.access==class_row['access']==0x601 and src.parent=='java/lang/Object'and
        src.interfaces==class_row['interfaces']==['org/lwjgl/system/CallbackI'],'Original public abstract callback interface changed')
    check(class_row['origin']['loader']=='vanilla-application'and not class_row['origin'].get('generated',False),'Original application-loader callback declaration required')
    check(len(src.methods)==len(class_row['method_ids']),'Callback original numeric namespace differs')
    found=[(i,m)for i,m in enumerate(src.methods)if m['name']=='invoke']
    check(len(found)==1,'Unique original invoke required');slot,m=found[0]
    check(m['descriptor']==DESCRIPTORS[kind-1]and m['access']==0x401 and src.code(m)is None,'Original abstract callback signature/Code0 changed')
    return dict(kind=kind,name=KINDS[kind-1],interface=name,type_id=class_row['id'],Class_SHA256=sha,
        declaration_uid=class_row['method_ids'][slot],declared_slot=slot,descriptor=m['descriptor'],access=m['access'],Code=None,
        declaration_callable=False,argument_count=descriptor_count(m['descriptor']))

def descriptor_count(desc):
    # These thirteen source-fixed signatures have only primitive/pointer scalars.
    check(desc in DESCRIPTORS,'Source callback descriptor required')
    return len(desc.split(')')[0])-1

def project(kinds,*,type_capacity,source_epoch_sha256,namespace_sha256,heap_cell,rtyp,jcls,bindings=None,profile='production'):
    check(type(type_capacity)is int and 0<type_capacity<=0x100000,'Source runtime type capacity required')
    for sha in(source_epoch_sha256,namespace_sha256):check(type(sha)is str and re.fullmatch('[0-9a-f]{64}',sha),'Complete source epoch/namespace digest required')
    check(profile in('production','controlled_native_fixture'),'Explicit source profile required')
    check(type(kinds)is list and len(kinds)==13 and [r['kind']for r in kinds]==list(range(1,14)),'Complete ordered thirteen-kind source directory')
    bindings={}if bindings is None else bindings;check(type(bindings)is dict,'Binding map required')
    rows=[];mask=0
    for row in kinds:
        kind=row['kind'];check((row['name'],row['interface'],row['descriptor'],row['access'],row['Code'],row['declaration_callable'])==
            (KINDS[kind-1],'org/lwjgl/glfw/GLFW'+KINDS[kind-1]+'CallbackI',DESCRIPTORS[kind-1],0x401,None,False),'Original callback facts changed')
        check(type(row['type_id'])is int and 0<=row['type_id']<type_capacity,'Original interface outside current runtime domain')
        check(re.fullmatch('[0-9a-f]{64}',row['Class_SHA256'])and type(row['declaration_uid'])is int and row['declaration_uid']>0,'Original declaration identity required')
        check(row['argument_count']==descriptor_count(row['descriptor']),'Original callback argument vector differs')
        binding=bindings.get(kind);ready=False
        if binding is not None:
            check(type(binding)is dict and binding.get('descriptor')==row['descriptor']and binding.get('Class_SHA256')==row['Class_SHA256'],'Dispatcher source signature/identity differs')
            if profile=='production':
                # No game AOT callback thunk has been admitted in this component
                # yet. A caller-provided "selected/verified" boolean cannot
                # manufacture that evidence. The ABI is ready for a later
                # separate real source/machine admission.
                raise ValueError('Actual game invokeinterface admission is unprovided; production mask must stay zero')
            else:check(binding.get('scope')=='controlled_native_fixture','Controlled callback evidence must not be relabeled production')
            check(kind in(3,4,5,6),'OS event decoder not implemented for this kind')
            check(symbol(binding['dispatcher'])!='boom_m'+str(row['declaration_uid']),'Abstract Code0 declaration is not a dispatcher')
            symbol(binding['type_symbol']);ready=True;mask|=1<<(kind-1)
        rows.append(dict(row,ready=ready,dispatcher=binding['dispatcher']if ready else None,type_symbol=binding['type_symbol']if ready else None,
            source_binding=binding,production_callable=ready and profile=='production'))
    check(set(bindings)<=set(range(1,14)),'Unknown callback binding key')
    return dict(schema='client_window_gateway_source_v1',profile=profile,owner_bytes=65536,root_cells=130,callback_capacity=128,event_capacity=256,
        type_capacity=type_capacity,source_epoch_sha256=source_epoch_sha256,namespace_sha256=namespace_sha256,
        heap_cell=symbol(heap_cell),rtyp=symbol(rtyp),jcls=symbol(jcls),rows=rows,implemented_OS_kind_mask=OS_KIND_MASK,
        enabled_kind_mask=mask,source_adapter_installed=False,current_VM_root_span_registered=False,
        Java_callback_game_execution=False,Vulkan635_unchanged=True,full_game_ready=False)

def assembly(kernel=None):
    text=KERNEL.read_text()if kernel is None else kernel
    check(type(text)is str and text.endswith('\n')and'\r'not in text,'Exact LF kernel text required')
    check(not any(line.strip().upper()=='END'for line in text.splitlines()),'Kernel must not end wrapper')
    return 'option casemap:none\n'+text+'\nEND\n'

def data_assembly(model):
    """Immutable closed-image pool: absent actual thunks emit ZERO/mask0."""
    check(model['schema']=='client_window_gateway_source_v1'and model['root_cells']==130,'Source model ABI changed')
    check(len(model['rows'])==13 and [r['kind']for r in model['rows']]==list(range(1,14)),'Source kind order changed')
    imports={OWNER,ROOTS,'boom_client_window_callback_span',model['heap_cell'],model['rtyp'],model['jcls']}
    for name in imports:symbol(name)
    mask=0
    for row in model['rows']:
        if row['ready']:
            mask|=1<<(row['kind']-1);imports|={symbol(row['dispatcher']),symbol(row['type_symbol'])}
    check(mask==model['enabled_kind_mask']and mask&~OS_KIND_MASK==0,'Source mask differs from provided/implemented kinds')
    check(model['profile']=='controlled_native_fixture'or mask==0,'Production game callback admission is unprovided')
    out='option casemap:none\n'+''.join('EXTERN '+n+':BYTE\n'for n in sorted(imports))
    out+='.const\nALIGN 8\ncwg_epoch BYTE '+','.join(str(x)for x in bytes.fromhex(model['source_epoch_sha256']))+'\n'
    out+='cwg_namespace BYTE '+','.join(str(x)for x in bytes.fromhex(model['namespace_sha256']))+'\n'
    out+='ALIGN 8\ncwg_kinds LABEL BYTE\n'
    for row in model['rows']:
        out+=' DWORD '+','.join(map(str,[row['kind'],int(row['ready']),row['type_id'],row['argument_count']]))+'\n'
        out+=' QWORD '+(row['type_symbol']or'0')+','+(row['dispatcher']or'0')+'\n'
    out+='ALIGN 8\nPUBLIC boom_client_window_source_sites\nboom_client_window_source_sites LABEL BYTE\n'
    for op,argc in sorted(ARGCOUNTS.items()):
        # Internal component operations. Production Java rewrite sites are NOT
        # manufactured here; they require a separate exact source-site manifest.
        out+=' DWORD 054535743h,1,64,'+str(op)+'\n DWORD '+str(argc)+',080000001h,0,0\n QWORD 0,cwg_epoch,cwg_namespace,0\n'
    out+='ALIGN 8\nPUBLIC '+POOL+'\n'+POOL+' DWORD 050475743h,1,192,128\n'
    out+=' QWORD '+','.join([model['heap_cell'],model['rtyp'],model['jcls'],ROOTS,OWNER+'+8192','cwg_kinds','cwg_epoch','cwg_namespace',OWNER,'boom_client_window_callback_span'])+'\n'
    out+=' DWORD '+str(model['type_capacity'])+',130,13,'+str(mask)+'\n QWORD 0,0,boom_client_window_source_sites\n'
    out+=' DWORD '+str(len(ARGCOUNTS))+',64\n QWORD 0,0,0,0,0,0\nEND\n'
    return out


def build_kernel(output,*,ml64=None):
    """Build only this component pair. Original Java sites/root registration
    and callback thunks remain explicit dependencies, not manufactured inputs.
    """
    import json,subprocess,time
    output=Path(output).resolve()
    check(any(output.is_relative_to(ROOT/p)for p in('.boom','dist'))and not output.exists(),'Fresh project ignored output required')
    ml64=Path(ml64 or'D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/ml64.exe')
    def artifact(p):
        p=Path(p).resolve();b=p.read_bytes();return dict(path=str(p),digest=dict(size=len(b),sha256=hashlib.sha256(b).hexdigest()))
    def save(p,value):
        with p.open('x',encoding='utf-8',newline='\n')as f:f.write(value if type(value)is str else json.dumps(value,indent=2)+'\n')
        return artifact(p)
    spec=importlib.util.spec_from_file_location('gateway_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py');reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
    inputs=[artifact(p)for p in[__file__,KERNEL,ml64,reader.__file__]];output.mkdir(parents=True);units=[];facts=[];start=time.monotonic()
    for mode in('actual','canonical'):
        d=output/mode;d.mkdir();asm=d/'client-window-gateway.asm';obj=d/'client-window-gateway.obj';save(asm,assembly())
        command=[str(ml64),'/nologo','/c','/Fo'+str(obj),str(asm)];save(d/'assembler-command.json',command)
        with(d/'assembler.log').open('xb')as log:r=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
        check(r.returncode==0,'Assembler failed: '+str(d/'assembler.log'))
        cf=reader.normalized_coff(obj);check(set(cf['exports'])==EXPORTS,'Exact public owner/root/call ABI required')
        units.append(dict(role='source-bound-client-window-gateway',assembly=artifact(asm),object=artifact(obj),exports=cf['exports'],imports=cf['imports']));facts.append(cf)
    check(facts[0]==facts[1],'Whole actual/canonical COFF differs')
    check(inputs==[artifact(ref['path'])for ref in inputs],'Build input changed')
    unit=dict(units[0],canonical_assembly=units[1]['assembly'],canonical_object=units[1]['object'])
    candidate=save(output/'candidate.json',dict(schema='client_window_gateway_component_candidate_v1',units=[unit],inputs=inputs,
        owner_bytes=65536,root_cells=130,source_OS_kind_mask=OS_KIND_MASK,production_game_callback_mask=0,
        required_unprovided=['actual Java source adapter/sites','real selected invokeinterface thunk admission','actual VM rootspan registration','rendered-frame present/resize/vsync'],
        original635_unchanged=True,native_executed=False,client_completed=False,full_game_ready=False))
    verification=save(output/'verification.json',dict(verified=True,candidate=candidate,complete_COFF_equal=True,source_wrapper_exact=True,
        inputs_before_after_equal=True,native_scope_separate=True,elapsed_seconds=time.monotonic()-start))
    return dict(candidate=candidate,verification=verification)

if __name__=='__main__':
    import argparse,json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--ml64',type=Path)
    a=p.parse_args();print(json.dumps(build_kernel(a.output,ml64=a.ml64)))
