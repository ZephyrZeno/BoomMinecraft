"""Build the native-only hidden WGL core owner from reusable ASM fragments."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/wgl_context_owner.asm.inc'
WINDOW_KERNEL=ROOT/'native/providers/win32_window_owner.asm.inc'
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
EXPORTS={'boom_wgl_context_owner_'+name for name in('init','open','clear_read','swap','pump','close')}
ABI=dict(version=1,owner_bytes=512,owner_magic=0x4f4c4757,config_bytes=96,config_magic=0x46434757,
    alignment=8,pixel_bytes=8,window_owner_offset=320,window_owner_bytes=192,
    minimum_major=3,minimum_minor=2,core_profile=1,WGL_forward_flag=2,GL_forward_flag=1,
    states=dict(empty=0,opening=1,ready=2,closing=3,closed=4,cleanup_retry=5),
    offsets=dict(state=12,osid=16,active=20,last_error=24,last_stage=28,creation_error=32,cleanup_error=36,
        pixel_format=40,self=48,hdc=56,bootstrap=64,core=72,create_attribs=80,major=88,minor=92,
        profile=96,flags=100,requested_major=104,requested_minor=108,requested_profile=112,requested_flags=116,
        creation_stage=120,cleanup_stage=124,hwnd=128,vendor=136,renderer=144,version=152,
        swaps=160,clear_reads=168,last_RGBA=176,last_GL_error=180,color_bits=192,alpha_bits=196,depth_bits=200,stencil_bits=204,PFD_flags=208),
    status=dict(ok=0,data=13,unsupported=50,arguments=87,missing_proc=127,busy=170,thread=1444,state=5023),
    pixel_policy=dict(color_bits=24,alpha_bits=8,depth_bits=24,stencil_bits=8,double_buffer=True,generic_software=False),
    default_framebuffer_and_no_pixel_pack_buffer=True,pack_row_and_skip_state_reset=True,
    same_OS_thread=True,fixed_address=True,initially_hidden=True,ShowWindow=False,
    JavaGC=False,GLFW_ABI=False,game_rendering_integrated=False,full_game_ready=False)

IMPORTS={'boom_win32_window_owner_init','boom_win32_window_owner_open','boom_win32_window_owner_pump','boom_win32_window_owner_close',
    'GetCurrentThreadId','GetLastError','SetLastError','GetWindowLongPtrW','SetWindowLongPtrW','GetDC','ReleaseDC',
    'ChoosePixelFormat','DescribePixelFormat','GetPixelFormat','SetPixelFormat','SwapBuffers',
    'wglGetCurrentContext','wglGetCurrentDC','wglCreateContext','wglMakeCurrent','wglDeleteContext','wglGetProcAddress',
    'glGetIntegerv','glGetError','glGetString','glDrawBuffer','glReadBuffer','glDisable','glColorMask','glClearColor',
    'glClear','glPixelStorei','glFinish','glReadPixels'}

def check(value,message):
    if not value:raise ValueError(message)
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def checked(ref):check(artifact(ref['path'])==ref,'Input changed: '+ref['path']);return Path(ref['path'])
def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as stream:
        stream.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def assembly(kernel=KERNEL):
    """Preserve the runtime fragment exactly, with a standalone MASM wrapper."""
    text=Path(kernel).read_text(encoding='utf-8')
    check(not any(line.strip().upper()=='END'for line in text.splitlines()),'Fragment must not end the assembler input')
    return 'option casemap:none\n'+text+'\nEND\n'

def context_requirement(raw,*,class_name,sha256):
    """Project exact constant Window hints from a source-locked original Class."""
    check(type(raw)is bytes and hashlib.sha256(raw).hexdigest()==sha256,'Original Window Class identity changed')
    ir=module('wgl_context_original_IR',ROOT/'scripts/verify-translation-ir.py')
    source=ir.Source(raw);check(source.name==class_name,'Original Window Class name changed')
    hints=[]
    def value(op,code):
        opcode,pc=op['opcode'],op['pc']
        if 2<=opcode<=8:return opcode-3
        if opcode in(16,17):return int.from_bytes(code[pc+1:pc+(2 if opcode==16 else 3)],'big',signed=True)
        if opcode in(18,19):return source.symbol(op['operand']['Constant']).get('Int')
        return None
    for slot,method in enumerate(source.methods):
        body=source.code(method)
        if body is None:continue
        code=body['bytes'];ops=list(ir.stream(code))
        for index,op in enumerate(ops):
            if op['opcode']!=184:continue
            member=source.member(op['operand']['Constant'])
            if(member['owner'],member['name'],member['descriptor'])!=('org/lwjgl/glfw/GLFW','glfwWindowHint','(II)V'):continue
            check(index>=2,'Window hint has no source arguments')
            hint,arg=value(ops[index-2],code),value(ops[index-1],code)
            check(hint is not None and arg is not None,'Window context hint is not a constant source pair')
            hints.append(dict(slot=slot,method=method['name'],Code_SHA256=hashlib.sha256(code).hexdigest(),PC=op['pc'],hint=hint,value=arg))
    wanted=(0x22002,0x22003,0x22006,0x22008)
    check(all(sum(row['hint']==key for row in hints)==1 for key in wanted),'Unique original context version/profile/flag hints required')
    values={row['hint']:row['value']for row in hints}
    check((values[0x22002],values[0x22003])>=(3,2),'Source requests an unsupported pre-core version')
    check(values[0x22006]==1 and values[0x22008]==0x32001,'Source must request core and forward-compatible context')
    return dict(Class_name=class_name,Class_SHA256=sha256,major=values[0x22002],minor=values[0x22003],core_profile=1,
        WGL_forward_flag=2,GL_forward_flag=1,hints=hints,source_only=True,original_client_executed=False)

def execute(command,log):
    save(log.with_suffix('.command.json'),[str(p)for p in command])
    with log.open('xb')as stream:
        result=subprocess.run([str(p)for p in command],stdout=stream,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
    check(result.returncode==0,'Tool failed: '+str(log))

def build(output,*,classfile,class_name,class_sha256,ml64=TOOLS/'ml64.exe',link=TOOLS/'link.exe',sdk_lib=SDK,kernel=KERNEL):
    output=Path(output).resolve()
    check(any(output.is_relative_to(ROOT/name)for name in('.boom','dist'))and not output.exists(),'Fresh project .boom/dist output required')
    output.mkdir(parents=True);started=time.monotonic();inputs=[]
    try:
        window=module('wgl_unchanged_window_source',ROOT/'scripts/win32-window-owner-source.py')
        reader=module('wgl_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
        requirement=context_requirement(Path(classfile).read_bytes(),class_name=class_name,sha256=class_sha256)
        check(requirement['major']==3 and requirement['minor']==2,'This client component pins the original1.21.1 minimum3.2')
        source_files=[Path(__file__),Path(kernel),WINDOW_KERNEL,Path(window.__file__),Path(reader.__file__),
            ROOT/'scripts/verify-translation-ir.py',Path(classfile),Path(ml64),Path(link)]
        libraries=[Path(sdk_lib)/(name+'.lib')for name in('kernel32','user32','gdi32','opengl32')]
        inputs=[artifact(path)for path in source_files+libraries]
        save(output/'client-context-requirement.json',requirement)
        images=[];pairs=[];all_units=[]
        for variant in('actual','canonical'):
            directory=output/variant;directory.mkdir();rows=[];objects=[];facts=[]
            for role,text,expected_exports,expected_imports in(
                ('win32-hidden-window-owner',window.assembly(WINDOW_KERNEL),window.EXPORTS,window.IMPORTS),
                ('wgl-core-context-owner',assembly(kernel),EXPORTS,IMPORTS)):
                asm=directory/(role+'.asm');obj=directory/(role+'.obj');save(asm,text)
                execute([ml64,'/nologo','/c','/Fo'+str(obj),asm],directory/(role+'-assembler.log'))
                cf=reader.normalized_coff(obj)
                check(set(cf['exports'])==expected_exports and set(cf['imports'])==expected_imports,'Explicit source ABI/import set differs: '+role)
                check(all(not row['size']for name,row in cf['sections'].items()if name in('.data','.bss')),'No mutable module-global state permitted')
                rows.append(dict(role=role,assembly=artifact(asm),object=artifact(obj),exports=sorted(expected_exports),imports=sorted(expected_imports)))
                objects.append(obj);facts.append(cf)
            image=directory/'wgl-context-owner.dll'
            command=[link,'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),*objects,*libraries]
            command+=['/EXPORT:'+name for name in sorted(EXPORTS)]
            execute(command,directory/'linker.log');images.append(artifact(image));all_units.append(rows);pairs.append(facts)
        check(pairs[0]==pairs[1],'Whole actual/canonical COFF differs')
        check(Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'Whole actual/canonical PE differs')
        check(all(artifact(ref['path'])==ref for ref in inputs),'Build input changed')
        units=[dict(a,canonical_assembly=c['assembly'],canonical_object=c['object'])for a,c in zip(*all_units)]
        candidate=save(output/'candidate.json',dict(schema='asm_WGL_core_owner_candidate_v1',abi=ABI,units=units,
            actual_image=images[0],canonical_image=images[1],client_context_requirement=requirement,inputs=inputs,
            unchanged_Win32_owner_source=True,all_game_runtime_code_ASM=True,managed_oops=False,GLFW_ABI=False,
            native_executed=False,original_client_started=False,full_game_ready=False))
        verification=save(output/'verification.json',dict(verified=True,candidate=candidate,complete_COFF_equal=True,complete_PE_byte_equal=True,
            source_wrapper_exact=True,unchanged_Win32_owner_source=True,normalized_COFF_SHA256=hashlib.sha256(json.dumps(pairs[0],sort_keys=True).encode()).hexdigest(),
            inputs_before_after_equal=True,native_execution_separate=True,elapsed_seconds=time.monotonic()-started))
        return dict(candidate=candidate,verification=verification)
    except BaseException as error:
        save(output/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),inputs=inputs));raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--client-context-class',type=Path,required=True)
    parser.add_argument('--client-context-class-name',required=True)
    parser.add_argument('--client-context-class-sha256',required=True)
    parser.add_argument('--ml64',type=Path,default=TOOLS/'ml64.exe')
    parser.add_argument('--link',type=Path,default=TOOLS/'link.exe')
    parser.add_argument('--sdk-lib',type=Path,default=SDK)
    parser.add_argument('--kernel',type=Path,default=KERNEL)
    args=parser.parse_args()
    print(json.dumps(build(args.output,classfile=args.client_context_class,class_name=args.client_context_class_name,
        class_sha256=args.client_context_class_sha256,ml64=args.ml64,link=args.link,sdk_lib=args.sdk_lib,kernel=args.kernel)),flush=True)
