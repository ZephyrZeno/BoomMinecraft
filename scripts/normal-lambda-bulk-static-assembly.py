"""Pure normal ASM renderer for source-admitted static-reference Lambda appends.

body(generated, sources) emits the unchanged original REF6 template, correcting
only the new SAM Context/Frame PC literals from the actual generated Class Code.
Argument/result casts and the single invokestatic use their original source PCs;
every edit has a complete inverse. Constructor, factory, layout, normal declaring
Class ensure and original Java entry remain in the original template.

module(manifest, sources, bindings, prefix_count) preserves the complete prior
mixed public/private/primitive renderer prefix and its method proof metadata.
The append region accepts reference captures/parameters under the original
static rule. Primitive-capture/SAM expansion belongs to a separate guarded API.
Declaration/value-argv order and the reference-only GC prefix remain intact.

This renderer does not establish source eligibility, access, module/loader or
annotation semantics. Callers must separately provide original source/Code,
prefix/policy/epoch compatibility and any exact direct-public-static
CallerSensitive admission. It neither generally admits CallerSensitive calls
nor replaces the actual generated hidden SAM caller Class with its lookupHost.
Class transformation or loader replacement invalidates the source contracts.

The API returns source and proof metadata only. It writes no output, allocates
no IDs and invokes no Sources constructor, assembler, linker, JVM or game.
Complete COFF, actual target ownership, Frame/Class/name/root graph validation
and runtime acceptance remain separate obligations.
"""
import hashlib
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

PREFIX=load('bulk_preserved_exact_primitive_private_public_renderer',ROOT/'scripts/normal-lambda-exact-primitive-assembly.py')
STATIC=load('bulk_original_static_reference_template',ROOT/'scripts/normal-lambda-assembly.py')
C=PREFIX.C
check,pc_source=PREFIX.check,PREFIX.pc_source

def actual_sam(g):
    return PREFIX.actual_sam(g)

def body(g,sources):
    plan=g['contract'];target=plan['implementation_member'];fields=g['layout']['fields']
    check(plan['rule']==C.RULE and plan['implementation']['reference_kind']==6 and
        all(C.reference(t) for t in plan['captures']+plan['sam_arguments']+plan['instantiated_arguments']),
        'Added static bridge only admits the checked original reference-parameter/capture rule')
    check(target['access']&8 and not target['access']&(0x100|0x400) and target['code_sha256'],
        'Original concrete static Java implementation required')
    check(g['layout']==dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=[
        dict(id=f['id'],index=i,name='c'+str(i),descriptor=t,offset=8*i,reference=True,storage_bytes=8)
        for i,(f,t) in enumerate(zip(fields,plan['captures']))]) and len(fields)==len(plan['captures']),
        'Exact reference-only capture layout and declaration order')
    method,code,ops,invoke_pc=actual_sam(g);mid=method['id']
    original=STATIC.body(g,sources)
    start=f'boom_m{mid}_body PROC FRAME\n';end=f'boom_m{mid}_body ENDP\n'
    check(original.count(start)==original.count(end)==1,'Unique original normal static SAM')
    left=original.index(start);right=original.index(end,left)+len(end);sam=original[left:right]
    casts_before=[op['pc'] for op in ops if op['opcode']==192 and op['pc']<invoke_pc]
    casts_after=[op['pc'] for op in ops if op['opcode']==192 and op['pc']>invoke_pc]
    check(len(casts_before)==sum(a!=b for a,b in zip(plan['sam_arguments'],plan['instantiated_arguments'])),
        'Actual source reference argument casts')
    old_pc=5*len(fields);mapping=[];cast=0
    for erased,instantiated in zip(plan['sam_arguments'],plan['instantiated_arguments']):
        old_pc+=2
        if erased!=instantiated:
            mapping.append((old_pc,casts_before[cast],'argument_checkcast'));cast+=1;old_pc+=3
    mapping.append((old_pc,invoke_pc,'static_invoke'))
    result=plan['instantiated_result'];has_cast=C.reference(result) and result!=plan['implementation_result']
    check(len(casts_after)==int(has_cast),'Actual source reference result cast')
    if has_cast:mapping.append((old_pc+3,casts_after[0],'result_checkcast'))
    edits=[]
    for old,new,role in mapping:
        before,after=pc_source(mid,old),pc_source(mid,new)
        check(sam.count(before)==1,'Unique original static template PC range: '+role)
        if before!=after:edits.append((sam.index(before),before,after,role))
    edits.sort();changed=sam
    for offset,before,after,role in reversed(edits):
        check(changed[offset:offset+len(before)]==before,'Exact static template PC edit offset')
        changed=changed[:offset]+after+changed[offset+len(before):]
    inverse=[];delta=0
    for offset,before,after,role in edits:
        inverse.append((offset+delta,after,before,role));delta+=len(after)-len(before)
    restored=changed
    for offset,after,before,role in reversed(inverse):
        check(restored[offset:offset+len(after)]==after,'Exact static template PC inverse offset')
        restored=restored[:offset]+before+restored[offset+len(after):]
    check(restored==sam,'Complete original static SAM inverse')
    source=original[:left]+changed+original[right:]
    check(f'lea rcx,boom_class{target["class_id"]}\n' in changed and
        'call boom_class_ensure32\n' in changed and f'call boom_m{target["method"]}\n' in changed,
        'Original declaring Class ensure and normal method envelope retained')
    check('boom_generated_instance_dispatch_' not in changed and 'boom_batch_virtual_invoke' not in changed and
        'boom_batch_call_' not in changed,'No virtual or business substitute for original static target')
    return source,dict(original_REF6_template=STATIC.__file__,actual_SAM_Code_SHA256=hashlib.sha256(code).hexdigest(),
        actual_source_PC_mapping=[dict(template_pc=a,actual_pc=b,role=r) for a,b,r in mapping],
        normal_target_entry='boom_m'+str(target['method']),normal_target_Class='boom_class'+str(target['class_id']),
        complete_original_template_PC_inverse=True,constructor_factory_layout_complement_exact=True,
        PC_edits=[dict(offset=o,before=a,after=b,role=r) for o,a,b,r in edits],
        original_template_SHA256=hashlib.sha256(original.encode()).hexdigest(),source_SHA256=hashlib.sha256(source.encode()).hexdigest(),
        original_Java_Code_modified=False,caller_Class_substitution=False,source_only=True)

def module(manifest,sources,bindings,prefix_count):
    check(type(prefix_count) is int and 0<prefix_count<len(manifest['generated']),'Explicit proper preserved prefix')
    parts=['.data?\nALIGN 8\nPUBLIC boom_lambda_failure_roots\nboom_lambda_failure_roots LABEL QWORD\n'];proofs=[]
    for ordinal,g in enumerate(manifest['generated']):
        if ordinal<prefix_count:
            kind=g['contract']['implementation']['reference_kind']
            source,proof=PREFIX.body(g,sources,None if kind in (6,7) else bindings.get(g['contract']['binding_label']))
        else:source,proof=body(g,sources)
        parts.append(source);proofs.append(dict(type_id=g['type_id'],**proof))
    parts.append(f'.const\nPUBLIC boom_lambda_failure_root_count\nboom_lambda_failure_root_count QWORD {len(manifest["generated"])}\n')
    return '\n'.join(parts),proofs
