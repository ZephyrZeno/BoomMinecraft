"""Compose symbolic constructor resolution over existing RTCN/RMN metadata.

This is an independent ASM object. Private MHRM helpers are copied by exact
source projection with a local prefix; only public runtime/owner APIs are
imports. The supplied namespace must separately admit its original Void type,
epoch, Class/MethodType layouts and RTCN rows. Resolution does not initialize a
target holder, allocate a receiver, select Java or make a constructor callable.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
POOL = 'boom_mhn_constructor_resolve_pool'
ENTRY = 'boom_mhn_constructor_resolve_external'
MAGIC = 0x5243484d
SCHEMA = 'MHCR64_v1_constructor_resolution_source'
DEFAULT_KERNEL = ROOT/'native/providers/mhn_constructor_resolve.asm.inc'
STATIC_HELPERS = ROOT/'native/providers/mhn_static_method_resolve.asm.inc'
LOOKUP_HELPERS = ROOT/'native/providers/mhn_static_method_lookup.asm.inc'
ERROR_HELPERS = ROOT/'native/providers/mhn_invoke_basic_resolve.asm.inc'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def fragment(text):
    require(isinstance(text, str) and text.endswith('\n') and '\r' not in text and
            not re.search(r'^\s*END\s*$', text, re.M | re.I),
            'Complete canonical LF ASM fragment required')
    return text


def project(*, void_type, source_epoch):
    """Project a caller-bound original primitive type; no metadata row copies.

    void_type is a small source view with type_id/name/descriptor/kind/loader.
    The enclosing source model binds that view to the original type catalogue.
    Its Class capacity is deliberately independent of the signature prefix.
    """
    require(isinstance(void_type, dict) and
            all(void_type.get(k) == v for k, v in
                (('name', 'void'), ('descriptor', 'V'), ('kind', 'primitive'), ('loader', 'bootstrap'))),
            'Original bootstrap primitive Void type required')
    ident = void_type.get('type_id')
    require(type(ident) is int and 0 <= ident < 2**32, 'Void source type ID required')
    require(type(source_epoch) is int and 0 < source_epoch < 2**64, 'Explicit source epoch required')
    return dict(schema=SCHEMA, magic=MAGIC, ABI=1, bytes=64, void_type=dict(void_type),
        source_epoch=source_epoch,
        symbols=dict(pool=POOL, MHRM='boom_mhn_method_pool', RTCN='boom_provider_constructor_pool',
                     MHCI='boom_mhn_constructor_init_pool'),
        canonical_constructor_kind=0x07020000, source_modifier_mask=0x1dff,
        declared_holder_only=True, target_initialized=False, target_allocated=False,
        original_name_type_resolution_preserved=True, new_oop_roots=[],
        RMN_domain='existing_MHRO128_Record128_RTCN_Row80',
        execution_or_callable_target_admitted=False)


def validate_model(model):
    require(isinstance(model, dict), 'Constructor source model required')
    expected = project(void_type=model['void_type'], source_epoch=model['source_epoch'])
    require(model == expected, 'Exact metadata-only MHCR64 source model required')


def render_rom(model):
    validate_model(model)
    names = model['symbols']
    return ('.const\nALIGN 8\nPUBLIC '+POOL+'\n'+POOL+' DWORD 05243484Dh,1,64,'+
            str(model['void_type']['type_id'])+'\n QWORD OFFSET '+names['MHRM']+
            ',OFFSET '+names['RTCN']+',OFFSET '+names['MHCI']+','+str(model['source_epoch'])+
            '\n QWORD 0,0\n').encode('utf-8')


def procedure(source, name):
    source = fragment(source)
    matches = list(re.finditer(r'^'+re.escape(name)+r' PROC PRIVATE(?: FRAME)?\n.*?^'+
                              re.escape(name)+r' ENDP\n', source, re.M | re.S))
    require(len(matches) == 1, 'One complete original private helper required: '+name)
    return matches[0][0]


def shared_helpers(*, static_source, lookup_source, error_source):
    """Emit six private helper bodies; prove each complete source inverse.

    RBX=Context, R13=MHRM, R12=actual heap for pool/object/Class/access helpers.
    type_text_equal uses ECX/EDX=type IDs, R8=MHRM and only volatile registers.
    The rooted exception helper has its own 144-byte call frame. Its three
    Scratch pointers and one active flag address caller offsets 1440/1472.
    """
    output = []
    facts = []
    selections = [(static_source, name, 'mhmm_') for name in (
        'mhmm_pool_valid', 'mhmm_check_object', 'mhmm_class_source_ok', 'mhmm_member_access')]
    selections += [(lookup_source, 'mhmm_type_text_equal', 'mhmm_'),
                   (error_source, 'mhbi_throw', 'mhbi_')]
    for source, name, prefix in selections:
        before = procedure(source, name)
        after = before.replace(prefix, 'mhcr_')
        offsets = []
        if name == 'mhbi_throw':
            for old, new, count in (('[rsp+2816]', '[rsp+1584]', 3),
                                    ('[rsp+2848]', '[rsp+1616]', 1)):
                require(after.count(old) == count, 'Original rooted exception scratch ABI differs')
                after = after.replace(old, new)
                offsets.append(dict(before=old, after=new, occurrences=count))
        reverse = after
        for edit in reversed(offsets):
            require(reverse.count(edit['after']) == edit['occurrences'], 'Ambiguous new error scratch offset')
            reverse = reverse.replace(edit['after'], edit['before'])
        require(reverse.replace('mhcr_', prefix) == before, 'Complete private helper source inverse differs')
        output.append(after)
        facts.append(dict(original_name=name, local_name=name.replace(prefix, 'mhcr_'),
                          original_source_SHA256=digest(source), original_helper_SHA256=digest(before),
                          local_helper_SHA256=digest(after), prefix_before=prefix, prefix_after='mhcr_',
                          stack_offset_edits=offsets, exact_complete_source_inverse=True,
                          private_helpers_linked_as_external=False))
    return '\n'.join(output), facts


PUBLIC_IMPORTS = {
    'boom_class_ensure32', 'boom_exception_set32', 'boom_heap_contains',
    'boom_java_class_load', 'boom_java_class_typeid', 'boom_java_property_copy',
    'boom_mhn_constructor_owner_intern', 'boom_mhn_invoke_basic_resolve_external',
    'boom_mhn_method_owner_enter', 'boom_mhn_method_owner_find', 'boom_mhn_method_owner_leave',
    'boom_mhn_method_scratch_acquire', 'boom_mhn_method_scratch_release', 'boom_mhn_method_scratch_set',
    'boom_object_check', 'boom_object_new', 'boom_runtime_row'}
DATA_IMPORTS = {'boom_heap_ptr', 'boom_mhn_method_pool', 'boom_provider_constructor_pool',
                'boom_mhn_constructor_init_pool', 'boom_mhn_method_owner',
                'boom_mhn_method_owner_pool', 'boom_normal_method_pool'}


def render_runtime(model, *, kernel=None, static_source=None, lookup_source=None, error_source=None):
    """Compose one code/readonly-data unit; the old providers stay unchanged.

    No old private symbol is imported and no PUBLIC visibility is changed.
    Full source, COFF/native and linked ownership admission are separate checks.
    """
    kernel = DEFAULT_KERNEL.read_text(encoding='utf-8') if kernel is None else kernel
    static_source = STATIC_HELPERS.read_text(encoding='utf-8') if static_source is None else static_source
    lookup_source = LOOKUP_HELPERS.read_text(encoding='utf-8') if lookup_source is None else lookup_source
    error_source = ERROR_HELPERS.read_text(encoding='utf-8') if error_source is None else error_source
    fragment(kernel)
    require(re.findall(r'^PUBLIC (\w+)$', kernel, re.M) == [ENTRY], 'Only constructor resolve may be exported')
    require(ENTRY+' PROC FRAME\n' in kernel and 'mhcr_service PROC PRIVATE FRAME\n' in kernel,
            'Independent constructor classifier/service required')
    require(not re.search(r'^EXTERN\b', kernel, re.M), 'Fragment imports belong to the renderer')
    helpers, inverses = shared_helpers(static_source=static_source, lookup_source=lookup_source,
                                       error_source=error_source)
    body = render_rom(model).decode()+'\n.code\n'+helpers+'\n'+kernel
    procedures = re.findall(r'^(\w+) PROC(?: PRIVATE)?(?: FRAME)?$', body, re.M)
    require(len(procedures) == len(set(procedures)), 'Duplicate local ASM procedure')
    targets = set(re.findall(r'^\s*(?:call|jmp) (boom_\w+)\s*$', body, re.M)) - set(procedures)
    require(targets == PUBLIC_IMPORTS, 'Actual public procedure imports differ from the source contract')
    references = set(re.findall(r'\bboom_\w+\b', body)) - set(procedures) - {POOL} - targets
    require(references == DATA_IMPORTS, 'Actual readonly/global imports differ from the source contract')
    imports = ''.join('EXTERN '+name+':PROC\n' for name in sorted(targets))
    imports += ''.join('EXTERN '+name+':BYTE\n' for name in sorted(references))
    text = 'option casemap:none\n'+imports+body+'\nEND\n'
    return text, dict(schema=1, source_SHA256=digest(text), kernel_SHA256=digest(kernel),
        helpers=inverses, public_procedure_imports=sorted(targets), global_imports=sorted(references),
        exports=[ENTRY, POOL], private_helper_imports=[], original_sources_changed=False,
        main_scratch_caller_offset=368, error_scratch_caller_offset=1440,
        error_scratch_helper_offset=1584, error_active_caller_offset=1472,
        error_active_helper_offset=1616, helper_frame_bytes_including_return=144,
        owner_lease_and_existing_8192_root_bank=True, new_persistent_oop_roots=[],
        target_initialized=False, target_allocated=False, native_or_game_execution_verified=False)


def routing_assembly(previous):
    """Replace only current MHN.resolve import/handler; keep VMInfo unchanged.

    The enclosing producer verifies source Class/declaration and actual COFF
    relocation ownership. This function proves the complete source inverse.
    """
    require(isinstance(previous, str), 'Current MHRG source required')
    newline = '\r\n' if '\r\n' in previous else '\n'
    require('\r' not in previous.replace('\r\n', ''), 'Mixed/unsupported newlines')
    text = previous.replace('\r\n', '\n')
    require('MHRG_NATIVE_COUNT EQU 13\n' in text and
            'boom_mhn_bindings_cells BYTE 312 DUP(?)\n' in text, 'Original thirteen native bindings required')
    before = 'boom_mhn_invoke_basic_resolve_external'
    after = ENTRY
    require(text.count('EXTERN '+before+':PROC\n') == 1 and
            len(re.findall(r'\b'+before+r'\b', text)) == 2 and after not in text,
            'Exactly one old resolve import and one handler required')
    require(re.search(r'^ DWORD 47023,4966,\d+,1\n QWORD OFFSET boom_m47023_native,OFFSET '+before+
                      r',OFFSET boom_trace_method47023$', text, re.M) is not None,
            'Original MHN.resolve native registration differs')
    require(re.search(r'^ DWORD 47027,4966,\d+,1\n QWORD OFFSET boom_m47027_native,OFFSET '
                      r'boom_mhn_invoke_basic_vm_info_external,OFFSET boom_trace_method47027$',
                      text, re.M) is not None, 'Current VMInfo registration must remain unchanged')
    result = re.sub(r'\b'+before+r'\b', after, text)
    require(re.sub(r'\b'+after+r'\b', before, result) == text, 'Complete routing source inverse differs')
    return result.replace('\n', newline)


def artifact(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    return dict(path=str(path), digest=dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    require(any(output.is_relative_to(ROOT/n) for n in ('.boom', 'target', 'dist')) and
            not output.exists(), 'Fresh ignored project output required')
    model = json.loads(args.model.read_text(encoding='utf-8'))
    assembly, proof = render_runtime(model)
    output.mkdir(parents=True)
    (output/'actual.asm').write_text(assembly, encoding='utf-8', newline='\n')
    proof['inputs'] = {name: artifact(path) for name, path in dict(model=args.model,
        source_API=__file__, kernel=DEFAULT_KERNEL, static_helpers=STATIC_HELPERS,
        lookup_helpers=LOOKUP_HELPERS, rooted_error_helpers=ERROR_HELPERS).items()}
    proof['assembly'] = artifact(output/'actual.asm')
    (output/'source-inverse.json').write_text(json.dumps(proof, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(dict(assembly=proof['assembly'], proof=artifact(output/'source-inverse.json'))), flush=True)


if __name__ == '__main__':
    main()
