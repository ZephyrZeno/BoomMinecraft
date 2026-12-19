"""Execute assembled array access entries with controlled heap checks and Java targets."""
import argparse
import ctypes as T
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOL=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U64=T.c_uint64


class Context(T.Structure):
    _fields_=[('kind',T.c_uint32),('pc',T.c_uint32),('method',T.c_uint32),('depth',T.c_uint32),('pending',U64),('aux',U64)]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def fixture(sites):
    cells = {s['handle'] for s in sites.values()}
    layouts = {s['layout'] for s in sites.values()}
    assert len(cells) == len(layouts) == 1
    cell, layout = cells.pop(), layouts.pop()
    variables = [cell, 'test_heap', 'test_layout', 'test_target', 'test_argv',
                 'test_context', 'test_result', 'test_throw']
    text = 'option casemap:none\n.data\n'
    text += ''.join(f'PUBLIC {k}\n{k} QWORD 0\n' for k in variables)
    text += f"""PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 123
PUBLIC {layout}
{layout} QWORD 0
.code
PUBLIC boom_heap_contains
boom_heap_contains PROC
 xor eax,eax
 cmp rcx,123
 jne outside
 cmp rdx,QWORD PTR [{cell}]
 jne outside
 mov rax,QWORD PTR [test_heap]
outside:
 ret
boom_heap_contains ENDP
PUBLIC boom_object_check
boom_object_check PROC
 lea rax,{layout}
 cmp rax,rdx
 jne invalid
 cmp rcx,QWORD PTR [{cell}]
 jne invalid
 cmp QWORD PTR [test_layout],0
 je invalid
 mov rax,rcx
 ret
invalid:
 mov DWORD PTR [r8],7
 xor eax,eax
 ret
boom_object_check ENDP
"""
    for s in sites.values():
        fn = s['target']['symbol']
        text += f"""PUBLIC {fn}
{fn} PROC
 mov QWORD PTR [test_context],rcx
 mov QWORD PTR [test_argv],rdx
 mov QWORD PTR [test_target],{s['target']['uid']}
 cmp QWORD PTR [test_throw],0
 je {fn}_return
 mov DWORD PTR [rcx],17
 mov QWORD PTR [rcx+16],12345
 xor eax,eax
 ret
{fn}_return:
 mov rax,QWORD PTR [test_result]
 ret
{fn} ENDP
"""
    return text + 'END\n', variables


def run(args):
    inputs=[]
    def pin(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());sites=json.loads(pin(source['qualification']).read_bytes())['batch']['request']['sites']
    machine=json.loads(pin(artifact(args.compiled)).read_bytes());assert machine['verified']and machine['source']==artifact(args.source)
    labels=set(sites)
    assert len(labels)==len(sites) and labels==set(source['exports'])
    code,=[u for u in machine['units']if set(u['exports'])==labels]
    assert code['assembly']['digest']==source['assembly']['digest'] and code['complete_COFF_equal']
    for key in('assembly','object','canonical_assembly','canonical_object'):pin(code[key])
    for path in(__file__,TOOL/'ml64.exe',TOOL/'link.exe'):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    text,names=fixture(sites);asm=out/'controlled.asm';asm.write_text(text,encoding='ascii');obj=out/'controlled.obj';dllpath=out/'controlled.dll'
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:result=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(name,(out/(name+'.log')).read_text(errors='replace'))
    command([str(TOOL/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(asm)],'assemble')
    exports=sorted(labels)+names
    command([str(TOOL/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(dllpath),str(obj),str(pin(code['object']))]+['/EXPORT:'+n for n in exports],'link')
    dll = T.WinDLL(str(dllpath))
    variables = {name: U64.in_dll(dll, name) for name in names}
    cases = []
    for label, site in sites.items():
        access = getattr(dll, label)
        access.argtypes = [T.POINTER(Context), T.POINTER(U64)]
        access.restype = U64
        write = site['member']['name'].startswith('set')
        for name in ('read_write', 'null_value', 'negative_index', 'wrong_handle', 'null_handle',
                     'outside_heap', 'wrong_layout', 'prior_error', 'pending', 'throw', 'null_argv', 'null_context'):
            for var in variables.values():
                var.value = 0
            ctx = Context(9 if name == 'prior_error' else 0, 8, 1024, 6, 77 if name == 'pending' else 0, 89)
            handle = 0 if name == 'null_handle' else 102 if name == 'wrong_handle' else 101
            argv = (U64 * 4)(handle, 202, 0xffffffff if name == 'negative_index' else 5,
                             0 if name == 'null_value' else 404)
            before = bytes(argv)
            variables[site['handle']].value = 101
            variables['test_heap'].value = int(name != 'outside_heap')
            variables['test_layout'].value = int(name != 'wrong_layout')
            variables['test_throw'].value = int(name == 'throw')
            value = 0 if write or name == 'null_value' else 0x12345678abcdef00
            variables['test_result'].value = value
            result = access(None if name == 'null_context' else T.byref(ctx), None if name == 'null_argv' else argv)
            called = name in ('read_write', 'negative_index', 'null_value', 'throw')
            assert bytes(argv) == before and (ctx.pc, ctx.method, ctx.depth, ctx.aux) == (8, 1024, 6, 89)
            assert variables['test_context'].value == (T.addressof(ctx) if called else 0)
            assert variables['test_argv'].value == (T.addressof(argv) if called else 0)
            assert variables['test_target'].value == (site['target']['uid'] if called else 0)
            assert result == (value if called and name != 'throw' else 0)
            assert ctx.pending == {'pending': 77, 'throw': 12345}.get(name, 0)
            assert ctx.kind == dict(throw=17, prior_error=9, null_handle=4, null_argv=7, wrong_handle=7,
                                    wrong_layout=7, outside_heap=7).get(name, 0)
            cases.append(dict(label=label, case=name, called=called, result=result))
    for ref in inputs:pin(ref)
    value=dict(verified=True,cases=cases,actual_object=code['object'],fixture=artifact(asm),DLL=artifact(dllpath),inputs=inputs,inputs_before_after_equal=True,
        original_Java_reference_methods_executed=False,real_heap_or_GC_executed=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
