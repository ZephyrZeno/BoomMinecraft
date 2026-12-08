"""Execute the real ASM PD/retention-routing fragment, without VM definition.

Opaque test pointers and an instrumented addClass callback test routing only;
they are not managed objects, original Java callbacks or a successful Class VM.
"""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def require(value,message):
    if not value:raise AssertionError(message)
class Context(C.Structure):
    _fields_=[('kind',C.c_uint32),('pc',C.c_uint32),('uid',C.c_uint32),('depth',C.c_uint32),('pending',C.c_uint64),('opaque',C.c_uint64)]
def main():
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('--output',type=Path,required=True);a=cli.parse_args();out=a.output.resolve();require(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored fixture');out.mkdir()
    source=ROOT/'native/providers/class_define_builtin.asm.inc';kernel=source.read_text();start=' test rdi,rdi\n jz cdb_t_boot_PD\n';end='cdb_t_commit:\n';require(kernel.count(start)==kernel.count(end)==1,'exact actual transaction fragment');fragment=kernel.split(start,1)[1].split(end,1)[0];fragment=start+fragment
    text='''OPTION CASEMAP:NONE
.data
PUBLIC fixture_calls,fixture_mode,fixture_loader,fixture_Class
fixture_calls QWORD 0
fixture_mode DWORD 0
ALIGN 8
fixture_loader QWORD 0
fixture_Class QWORD 0
fixture_pool QWORD 13 DUP(0),OFFSET fixture_addClass
.code
fixture_addClass PROC
 inc QWORD PTR [fixture_calls]
 mov r8,QWORD PTR [rdx]
 mov QWORD PTR [fixture_loader],r8
 mov r8,QWORD PTR [rdx+8]
 mov QWORD PTR [fixture_Class],r8
 cmp DWORD PTR [fixture_mode],0
 je fixture_callback_done
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],12345678h
fixture_callback_done:
 xor eax,eax
 ret
fixture_addClass ENDP
PUBLIC fixture_route
fixture_route PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 mov rax,rdx
 mov rdi,r8
 lea rsi,fixture_pool
 mov r14d,87654321h
 xor r15d,r15d
 test rdi,rdi
 jz fixture_loader_ready
 mov r15,QWORD PTR [rdi]
fixture_loader_ready:
'''+fragment+'''cdb_t_commit:
 mov eax,1
 jmp fixture_done
cdb_t_gap:
 cmp DWORD PTR [rbx],0
 jne cdb_t_fail
 cmp QWORD PTR [rbx+16],0
 jne cdb_t_fail
 mov DWORD PTR [rbx],20
cdb_t_fail:
 xor eax,eax
fixture_done:
 add rsp,160
 pop r15
 pop r14
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_route ENDP
END
'''
    asm=out/'fixture.asm';asm.write_text(text);refs=[artifact(p)for p in(__file__,source,TOOLS/'ml64.exe',TOOLS/'link.exe')]
    commands=[[str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(out/'fixture.obj'),str(asm)],[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(out/'routing.dll'),str(out/'fixture.obj'),*['/EXPORT:'+n for n in('fixture_route','fixture_calls','fixture_mode','fixture_loader','fixture_Class')]]]
    for i,cmd in enumerate(commands):
        r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60);(out/('build-'+str(i)+'.log')).write_bytes(r.stdout);require(r.returncode==0,'fixture build '+str(i))
    dll=C.WinDLL(str(out/'routing.dll'));call=dll.fixture_route;call.argtypes=[C.POINTER(Context),C.c_void_p,C.c_void_p];call.restype=C.c_uint32;calls=C.c_uint64.in_dll(dll,'fixture_calls');mode=C.c_uint32.in_dll(dll,'fixture_mode');results=[]
    scenarios=[('VM_root_NULL_PD',None,0,0,1,0,0),('VM_root_nonnull_PD_rejected',None,17,0,0,20,0),('native_bootstrap_NULL_PD',0,0,0,1,0,0),('native_bootstrap_explicit_PD',0,17,17,1,0,0),('native_bootstrap_PD_mismatch',0,17,18,0,20,0),('nonnull_loader_NULL_PD_rejected',99,0,0,0,20,0),('nonnull_loader_PD_mismatch',99,17,18,0,20,0),('nonnull_loader_exact_PD_callback',99,17,17,1,0,1),('callback_pending_preserved',99,17,17,0,16,1)]
    for name,loader,pd,argpd,expected,kind,callbacks in scenarios:
        calls.value=0;mode.value=int(name=='callback_pending_preserved');ctx=Context(0,31,41,7,0,0x123456789abcdef);argv=(C.c_uint64*7)(loader or 0,0,0,0,0,argpd,0)if loader is not None else None
        returned=call(C.byref(ctx),pd,C.addressof(argv)if argv is not None else 0);require(returned==expected and ctx.kind==kind and calls.value==callbacks,name);require((ctx.pc,ctx.uid,ctx.depth,ctx.opaque)==(31,41,7,0x123456789abcdef),'Context metadata '+name)
        if callbacks:require(C.c_uint64.in_dll(dll,'fixture_loader').value==loader and C.c_uint64.in_dll(dll,'fixture_Class').value==0x87654321,'callback actual arguments')
        require(ctx.pending==(0x12345678 if name=='callback_pending_preserved'else 0),'pending '+name);results.append(dict(case=name,passed=True))
    require(all(artifact(r['path'])==r for r in refs),'inputs changed');proof=dict(verified=True,scope='Actual ASM post-CLPD routing fragment only; opaque pointer fixtures/instrumented callback, not whole VM definition or original Java',case_count=len(results),cases=results,inputs=refs,DLL=artifact(out/'routing.dll'),inputs_before_after_equal=True,full_game_ready=False);(out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n');print(json.dumps(dict(verified=True,cases=len(results))))
if __name__=='__main__':main()
