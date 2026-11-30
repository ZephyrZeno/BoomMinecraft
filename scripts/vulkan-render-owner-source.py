"""Build the native-only Vulkan 1.2 render owner from reusable ASM fragments."""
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
KERNEL=ROOT/'native/providers/vulkan_render_owner.asm.inc'
WINDOW_KERNEL=ROOT/'native/providers/win32_window_owner.asm.inc'
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
EXPORTS={'boom_vulkan_render_owner_'+name for name in('init','open','clear_read','present','pump','close')}
ABI=dict(version=1,owner_bytes=4096,owner_magic=0x4f524b56,config_bytes=64,config_magic=0x46434b56,
    api_version=0x402000,alignment=8,pixel_bytes=32,window_owner_offset=1920,window_owner_bytes=192,
    dispatch_offset=1280,render_semaphores_offset=2112,present_fences_offset=2240,present_pending_offset=2368,
    required_instance_extensions=['VK_KHR_surface','VK_KHR_win32_surface','VK_KHR_get_surface_capabilities2','VK_EXT_surface_maintenance1'],
    required_device_extensions=['VK_KHR_swapchain','VK_EXT_swapchain_maintenance1'],swapchainMaintenance1=True,
    hardware_types=[1,2],software_fallback=False,readback_format=37,readback_extent=[2,2],
    per_image_render_semaphores=True,maintenance1_present_fences=True,Idle_is_not_present_completion=True,
    same_OS_thread=True,fixed_address=True,initially_hidden=True,ShowWindow=False,
    JavaGC=False,GLFW_ABI=False,original_GL_adaptation=False,game_rendering_integrated=False,full_game_ready=False)
IMPORTS={'boom_win32_window_owner_init','boom_win32_window_owner_open','boom_win32_window_owner_pump','boom_win32_window_owner_close',
    'GetCurrentThreadId','LoadLibraryExW','GetProcAddress','FreeLibrary','GetProcessHeap','HeapAlloc','HeapFree','GetClientRect'}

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

def execute(command,log):
    save(log.with_suffix('.command.json'),[str(p)for p in command])
    with log.open('xb')as stream:
        result=subprocess.run([str(p)for p in command],stdout=stream,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
    check(result.returncode==0,'Tool failed: '+str(log))

def build(output,*,ml64=TOOLS/'ml64.exe',link=TOOLS/'link.exe',sdk_lib=SDK,kernel=KERNEL):
    output=Path(output).resolve()
    check(any(output.is_relative_to(ROOT/name)for name in('.boom','dist'))and not output.exists(),'Fresh project .boom/dist output required')
    output.mkdir(parents=True);started=time.monotonic();inputs=[]
    try:
        window=module('vulkan_unchanged_window_source',ROOT/'scripts/win32-window-owner-source.py')
        reader=module('vulkan_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
        source_files=[Path(__file__),Path(kernel),WINDOW_KERNEL,Path(window.__file__),Path(reader.__file__),
            Path(ml64),Path(link)]
        libraries=[Path(sdk_lib)/(name+'.lib')for name in('kernel32','user32')]
        inputs=[artifact(path)for path in source_files+libraries]
        images=[];pairs=[];all_units=[]
        for variant in('actual','canonical'):
            directory=output/variant;directory.mkdir();rows=[];objects=[];facts=[]
            for role,text,expected_exports,expected_imports in(
                ('win32-hidden-window-owner',window.assembly(WINDOW_KERNEL),window.EXPORTS,window.IMPORTS),
                ('vulkan-core-context-owner',assembly(kernel),EXPORTS,IMPORTS)):
                asm=directory/(role+'.asm');obj=directory/(role+'.obj');save(asm,text)
                execute([ml64,'/nologo','/c','/Fo'+str(obj),asm],directory/(role+'-assembler.log'))
                cf=reader.normalized_coff(obj)
                check(set(cf['exports'])==expected_exports and set(cf['imports'])==expected_imports,'Explicit source ABI/import set differs: '+role)
                check(all(not row['size']for name,row in cf['sections'].items()if name in('.data','.bss')),'No mutable module-global state permitted')
                rows.append(dict(role=role,assembly=artifact(asm),object=artifact(obj),exports=sorted(expected_exports),imports=sorted(expected_imports)))
                objects.append(obj);facts.append(cf)
            image=directory/'vulkan-context-owner.dll'
            command=[link,'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),*objects,*libraries]
            command+=['/EXPORT:'+name for name in sorted(EXPORTS)]
            execute(command,directory/'linker.log');images.append(artifact(image));all_units.append(rows);pairs.append(facts)
        check(pairs[0]==pairs[1],'Whole actual/canonical COFF differs')
        check(Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'Whole actual/canonical PE differs')
        check(all(artifact(ref['path'])==ref for ref in inputs),'Build input changed')
        units=[dict(a,canonical_assembly=c['assembly'],canonical_object=c['object'])for a,c in zip(*all_units)]
        candidate=save(output/'candidate.json',dict(schema='asm_Vulkan12_core_owner_candidate_v1',abi=ABI,units=units,
            actual_image=images[0],canonical_image=images[1],inputs=inputs,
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
    parser.add_argument('--ml64',type=Path,default=TOOLS/'ml64.exe')
    parser.add_argument('--link',type=Path,default=TOOLS/'link.exe')
    parser.add_argument('--sdk-lib',type=Path,default=SDK)
    parser.add_argument('--kernel',type=Path,default=KERNEL)
    args=parser.parse_args()
    print(json.dumps(build(args.output,ml64=args.ml64,link=args.link,sdk_lib=args.sdk_lib,kernel=args.kernel)),flush=True)
