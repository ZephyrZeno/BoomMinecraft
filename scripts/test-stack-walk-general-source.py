"""Pure Source regressions for explicit Trace rows, flags and native ABI."""
import importlib.util
import hashlib
from pathlib import Path
import json
import struct
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
sp=importlib.util.spec_from_file_location('tested_stack_walk_general_source',HERE/'stack-walk-general-source.py')
S=importlib.util.module_from_spec(sp);sp.loader.exec_module(S)


def main():
    cases=[]
    def positive(name,callback):
        callback();cases.append(dict(case=name,passed=True))
    def negative(name,callback):
        try:callback()
        except ValueError:cases.append(dict(case=name,rejected=True));return
        raise AssertionError('Malformed Source accepted: '+name)
    row='boom_trace_method1 DWORD 1,0\n QWORD OFFSET boom_t9\n DWORD 3,9\n QWORD 0\n'
    head='boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh\n DWORD 1,0\n'
    def row_ok():
        rows,count=S.trace_rows(head+row,3)
        assert count==1 and rows==[None,(9,0,3,True),None]
    positive('sparse UID capacity differs from provided row count',row_ok)
    negative('duplicate Trace UID',lambda:S.trace_rows(head.replace('DWORD 1,0','DWORD 2,0')+row+row,3))
    negative('out of bounds UID',lambda:S.trace_rows(head+row.replace('method1 DWORD 1','method4 DWORD 4'),3))
    negative('repeated UID mismatch',lambda:S.trace_rows(head+row.replace('DWORD 1,0','DWORD 2,0'),3))
    negative('wrong declaring type pointer',lambda:S.trace_rows(head+row.replace('boom_t9','boom_t8'),3))
    negative('header row count mismatch',lambda:S.trace_rows(head.replace('DWORD 1,0','DWORD 2,0')+row,3))
    for name,access,method,classaccess,flags,expected in[
        ('virtual method',1,'f',1,0,0x05010001),('interface method',1,'f',0x201,0,0x09010001),
        ('private method',2,'f',1,0,0x07010002),('static method',9,'f',1,0,0x06010009),
        ('constructor',1,'<init>',1,0,0x07020001),('final declaring class',1,'f',0x11,0,0x07010001),
        ('native caller sensitive method',0x109,'f',1,8|32,0x06110109)]:
        positive(name,lambda a=access,m=method,c=classaccess,f=flags,e=expected:assert_equal(S.member_flags(a,m,c,f),e))
    native=(HERE.parents[0]/'native/providers/stack_walk_general.asm.inc').read_text(encoding='utf8')
    dispatch=(HERE.parents[0]/'native/providers/stack_walk_general_dispatch.asm.inc').read_text(encoding='utf8')
    positive('two native intern calls use owned argv40 then Pool96',lambda:assert_equal(native.count(
        ' mov QWORD PTR [rsp+40],rax\n mov rcx,rbx\n lea rdx,[rsp+40]\n lea r8,boom_java_string_intern_pool\n call boom_java_string_intern\n'),2))
    positive('root bank declaration remains exact',lambda:assert_equal(native.count('boom_stack_walk_general_identity_roots QWORD 16384 DUP (?)\n'),1))
    positive('mode6 retained tail route',lambda:assert_equal(dispatch.count(
        'swg_dispatch_legacy:\n lea r8,boom_provider_stack_walk_pool\n jmp boom_provider_stack_walk_service\n'),1))
    domain=json.loads((HERE.parents[0]/'native/providers/stack_walk_general_abi.json').read_bytes())
    positive('published service digest matches the actual assembly input',lambda:assert_equal(
        hashlib.sha256((HERE.parents[0]/'native/providers/stack_walk_general.asm.inc').read_bytes()).hexdigest(),domain['service_SHA256']))
    binding=domain['Source_capacity_binding']
    for operand,key in (('[r10+12]','method_capacity'),('[r10+36]','type_capacity'),
                        ('[r9+208]','type_capacity'),('[r9+212]','method_capacity')):
        positive('kernel capacity bound matches the Source domain '+operand,lambda o=operand,k=key:assert_equal(
            native.count(' cmp DWORD PTR '+o+','+str(binding[k])+'\n'),1))
    pool=S.pool_assembly(domain,0xc34e54f554f24ccd)
    positive('SWGP pool source has explicit metadata epoch',lambda:assert_equal(pool.count(' QWORD 0C34E54F554F24CCDh\n'),1))
    positive('busy close remains a real87',lambda:assert_equal(native.count(' mov eax,87\n'),1))
    print(json.dumps(dict(verified=True,source_only=True,cases=cases,count=len(cases),Native_or_Guest=False)),flush=True)


def assert_equal(value,expected):
    if value!=expected:raise AssertionError((value,expected))


if __name__=='__main__':main()
