"""Additive ASM renderer for real zero-capture SAM(reference,int)void Classes.

Uses the published generic primitive template and full Context32/cleanup Source
adapter. REF9 replaces only the SAM's static-call block with an exact original
interface dispatch recipe. Abstract declaration bodies are never invoked.
"""
import hashlib
from pathlib import Path
import re

from importlib.util import spec_from_file_location,module_from_spec
import sys
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=spec_from_file_location(name,path);value=module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value


SOURCE=load('ri_void_checked_Source',ROOT/'scripts/normal-lambda-ref-int-void-source.py')
BOUNDARIES=load('ri_void_preserved_pending_template',ROOT/'scripts/normal-lambda-ref-z-static-assembly.py')
INSTANCE=load('ri_void_preserved_instance_dispatch',ROOT/'scripts/normal-lambda-instance-assembly.py')
check=BOUNDARIES.check
_all_PCs,_pc_Source_inverse=SOURCE.source_variant(BOUNDARIES._all_method_PCs,[
    ("(177 if name == '<init>' else 176)","(177 if SOURCE.P.signature(method['descriptor'])[1]=='V' else 176)"),
    ("raw.member(o['operand']['Constant'])","raw.member(o['operand'].get('Constant',o['operand'].get('Interface',{}).get('constant',0)))")])


def actual_sam(g):
    ref=g['class_file'];blob=Path(ref['path']).read_bytes()
    check(len(blob)==ref['digest']['size'] and hashlib.sha256(blob).hexdigest()==ref['digest']['sha256'],'Actual generated RI/V Class bytes')
    check(blob==SOURCE.generated_class(g['contract']),'Entire ordinary Class must equal the checked automatic writer')
    raw=SOURCE.I.Source(blob);plan=g['contract'];[declaration]=[m for m in raw.methods if m['name']==plan['sam_name']]
    [method]=[m for m in g['methods'] if m['name']==plan['sam_name']]
    code=raw.code(declaration)['bytes'];ops=list(SOURCE.I.stream(code));calls=[o for o in ops if o['opcode'] in (182,183,184,185)]
    check(method['code_length']==len(code) and method['code_sha256']==hashlib.sha256(code).hexdigest(),'Generated RI/V SAM Code identity')
    kind=plan['implementation']['reference_kind'];opcode={6:184,9:185}[kind]
    check(len(calls)==1 and calls[0]['opcode']==opcode and [o['opcode'] for o in ops[:2]]==[25,21] and ops[-1]['opcode']==177,
        'Actual reference load, int load, exact invocation and void return')
    operand=calls[0]['operand'];constant=operand.get('Constant',operand.get('Interface',{}).get('constant',0))
    check(raw.member(constant)=={k:plan['implementation'][k] for k in ('owner','name','descriptor','interface')},'Exact actual implementation MethodRef/InterfaceMethodRef')
    if kind==9:
        pc=calls[0]['pc'];check(code[pc+3:pc+5]==bytes([2,0]),'Actual invokeinterface receiver+I count and reserved0')
    return method,code,ops,calls[0]['pc']


def body(g,sources,binding=None):
    plan=g['contract'];SOURCE.domain(plan)
    check(g['layout']['payload_bytes']==g['layout']['reference_prefix']==len(g['layout']['fields'])==0,'Actual zero-capture ordinary object layout')
    method,code,ops,pc=actual_sam(g);mid=method['id'];kind=plan['implementation']['reference_kind'];target=plan['implementation_member']
    text,pending=BOUNDARIES._pending_template(g,sources)
    check(' mov eax,DWORD PTR [r12+16]\n mov eax,eax\n mov QWORD PTR [rsp+72],rax\n' in text,'Exact int low32 marshaled after the real reference argument')
    start=text.index(f'boom_m{mid}_body PROC FRAME\n');end=text.index(f'boom_m{mid}_body ENDP\n',start)+len(f'boom_m{mid}_body ENDP\n')
    sam=text[start:end];before_sam=sam;call_inverse=None
    if kind==6:
        check(binding is None and target['access']&8 and target['code_sha256'] and
            plan['ordinary_target']['CallerSensitive'] is False and plan['ordinary_target']['signature_polymorphic'] is False,
            'Original ordinary static normal Java entry remains intact')
    else:
        check(binding and binding['site']['opcode']==185 and binding['site']['resolved_method']==target['method']
            and binding['site']['descriptor']==plan['implementation']['descriptor'] and
            binding['site']['dispatch']['symbolic_owner']==target['class_id'] and
            binding['site']['dispatch']['receiver_constraint']==target['class_id'] and
            binding['site']['dispatch']['interface'] is True,'Exact original public interface dispatch recipe required')
        check(plan['ordinary_target']['CallerSensitive'] is False and plan['ordinary_target']['signature_polymorphic'] is False
            and plan['invocation']['declaring_owner_initialization_requested'] is False
            and plan['invocation']['direct_declared_Java_body_required'] is False,'No static initialization or abstract body for REF9')
        first=sam.index(' lea rcx,boom_class'+str(target['class_id'])+'\n')
        old_call=' call boom_m'+str(target['method'])+'\n';last=sam.index(old_call,first)+len(old_call)
        before=sam[first:last];after=' mov rcx,rbx\n lea rdx,[rsp+64]\n call '+binding['label']+'\n'
        sam=sam[:first]+after+sam[last:]
        restored=sam[:first]+before+sam[first+len(after):]
        check(restored==before_sam and 'call boom_m'+str(target['method'])+'\n' not in sam
            and 'lea rcx,boom_class'+str(target['class_id'])+'\n' not in sam,'Whole interface-call inverse and no abstract body/interface initializer')
        call_inverse=dict(offset=first,before=before,after=after,whole_SAM_inverse=True,original_dispatch=binding)
        text=text[:start]+sam+text[end:]
    text,PCs=_all_PCs(g,text)
    check(BOUNDARIES.BASE.pc_source(mid,pc) in text and PCs['methods'][plan['sam_name']]['return_PC']==ops[-1]['pc'],'Actual call and return PCs')
    return text,dict(rule=SOURCE.RULE,Source_only=True,assembled_or_executed=False,
        maintained_pending_template=pending,interface_call_inverse=call_inverse,actual_method_PCs=PCs,
        PC_adapter_Source_inverse=_pc_Source_inverse,actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),
        exact_I_low32=True,void_result_zero=True,abstract_declaration_called_directly=False,
        original_Java_Code_changed=False)


def module(manifest,sources,bindings):
    parts=['.data?\nALIGN 8\nPUBLIC boom_lambda_failure_roots\nboom_lambda_failure_roots LABEL QWORD\n'];proofs=[]
    for g in manifest['generated']:
        text,proof=body(g,sources,bindings.get(g['contract']['binding_label']));parts.append(text);proofs.append(proof)
    parts.append('.const\nPUBLIC boom_lambda_failure_root_count\nboom_lambda_failure_root_count QWORD '+str(len(proofs))+'\n')
    return '\n'.join(parts),proofs
