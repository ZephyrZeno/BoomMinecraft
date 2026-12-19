"""Register a contiguous bank of generated class initialization failures.

The class states refer to individual cells. Only the owning array is a GC
span. Its address and size must agree in the directory and stack snapshot.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location('lambda_roots_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COFF = _load('provider-native-roots')
SCOPE = _load('assembly-root-scope')
ASM = _load('normal-lambda-runtime-append-source')
require = SCOPE.need
SNAPSHOT = 'boom_provider_native_roots_full_snapshot'


def _aliases(records, span, code):
    ids = [record['type_id'] for record in records]
    require(ids and ids == span['type_ids'] and len(set(ids)) == len(ids) == span['count']
            and all(type(cid) is int and cid >= 0 for cid in ids), 'Expected one root per generated class')
    result = []
    for index, (record, cid) in enumerate(zip(records, ids)):
        require(record['class_id'] == cid and record['origin'].get('generated')
                and record['class_failure_root_initial'] == record['class_initialization_state_initial'] == 0,
                'Expected an uninitialized generated class with a null failure root')
        alias = f'boom_lambda_failure_root{cid}'
        expected = (f'PUBLIC boom_class{cid}\nboom_class{cid} DWORD 0434C4153h,2,0,0\n'
                    f' QWORD OFFSET boom_lambda_initialize{cid}\n DWORD {cid},0\n'
                    f' QWORD 0,0,0,OFFSET {alias}\n')
        require(code.count(expected) == 1 and code.count(f'EXTERN {alias}:BYTE\n') == 1
                and code.count(f'OFFSET {alias}\n') == 1, 'Generated class failure slot differs')
        result.append(dict(symbol=alias, span=span['symbol'], offset_cells=index))
    return result


def _snapshot(text, spans):
    total = SCOPE.snapshot_count(text, spans)
    fixed = COFF.STANDARD_SOURCE_SPANS + [COFF.PRIMORDIAL_SPAN]
    require(total == len(fixed) + len(spans), 'Missing VM root spans')
    proc = SCOPE.only(r'^' + SNAPSHOT + r' PROC FRAME\n[\s\S]*?^' + SNAPSHOT + r' ENDP$', text, SNAPSHOT)[0]
    for i, (pointer, counter) in enumerate(fixed):
        offset = 48 + 16 * i
        expected = (f' lea rax,{pointer}\n mov QWORD PTR [rsp+{offset}],rax\n'
                    f' mov rax,QWORD PTR [{counter}]\n mov QWORD PTR [rsp+{offset + 8}],rax\n')
        require(proc.count(expected) == 1, 'Wrong VM root or dynamic count')
    return total, proc


def _append(edit, declaration, scope):
    name, cells = declaration['symbol'], declaration['count']
    spans = SCOPE.selected_spans(edit.text)
    total, proc = _snapshot(edit.text, spans)
    old_cells = sum(size for _, size in spans)
    require((total, len(spans), old_cells) ==
            (scope['total_spans'], scope['selected_spans'], scope['selected_cells']),
            'Root scope differs from linked parent')
    require(COFF.SYMBOL.fullmatch(name) and not re.search(r'\b' + re.escape(name) + r'\b', edit.text)
            and type(cells) is int and 0 < cells <= COFF.MAX_CELLS, 'Expected a new root bank')
    offset = 48 + 16 * total
    frame = offset + 8
    require(frame + 16 < 4096, 'Larger snapshot frames require stack probing')
    tail = f' lea rcx,[rsp+48]\n mov edx,{total}\n'
    added = (f' lea rax,{name}\n mov QWORD PTR [rsp+{offset}],rax\n'
             f' mov QWORD PTR [rsp+{offset + 8}],{cells}\n')
    updated = proc.replace(f' sub rsp,{frame}\n .allocstack {frame}\n',
                           f' sub rsp,{frame + 16}\n .allocstack {frame + 16}\n', 1)
    updated = updated.replace(tail, added + f' lea rcx,[rsp+48]\n mov edx,{total + 1}\n', 1)
    updated = updated.replace(f' add rsp,{frame}\n ret\n', f' add rsp,{frame + 16}\n ret\n', 1)
    edit.externs([name])
    anchor = 'PUBLIC boom_selected_provider_root_span_count\n'
    edit.replace(anchor, f' QWORD OFFSET {name},{cells}\n' + anchor, 'Append failure root bank')
    for key, number, increment in [('span', len(spans), 1), ('cell', old_cells, cells)]:
        header = f'boom_selected_provider_root_{key}_count QWORD '
        edit.replace(f'{header}{number}\n', f'{header}{number + increment}\n', 'Update ' + key + ' count')
    edit.replace(proc, updated, 'Append root data to the full snapshot and its unwind frame')
    after = SCOPE.selected_spans(edit.text)
    require(after == spans + [(name, cells)] and _snapshot(edit.text, after) == (total + 1, updated),
            'Existing root spans or new snapshot differ')
    return edit.plan(previous_spans=spans, selected_spans=after, total_spans=total + 1,
                     selected_cells=old_cells + cells, frame_bytes=frame + 16)


def project(entry, namespace, code, bank, linked_scope):
    """Check both assembled banks, then emit an invertible entry source update."""
    records = namespace['new_normal_additions']
    spans = namespace['new_failure_root_spans']
    require(len(spans) == 1 and [r['type_id'] for r in records] ==
            list(range(namespace['old_type_capacity'], namespace['type_capacity'])),
            'Expected a contiguous generated class tail with one physical failure bank')
    span, = spans
    require(code['complete_COFF_equal'] and bank['complete_COFF_equal']
            and bank['assembly']['digest'] == span['assembly']['digest'], 'Unverified factory or failure storage')
    aliases = _aliases(records, span, COFF.checked(code['assembly']).read_text('utf8'))
    declaration = dict(symbol=span['symbol'], count=span['count'], kind='strong_oop')
    names = {a['symbol'] for a in aliases}
    require(names <= set(code['imports']) and set(bank['exports']) == names | {span['symbol']},
            'Factory and storage must agree on cell identities')
    proofs = []
    for prefix in ('', 'canonical_'):
        require(bank[prefix + 'assembly']['digest'] == span['assembly']['digest'], 'Different bank source')
        proof, = COFF.verify_object(COFF.checked(bank[prefix + 'object']), [declaration],
                                    assembly=COFF.checked(bank[prefix + 'assembly']), aliases=aliases)
        proofs.append(proof)
    require(not COFF.checked(bank['object']).samefile(COFF.checked(bank['canonical_object'])),
            'Independent bank objects required')
    edit = ASM.Edit(entry)
    plan = _append(edit, declaration, linked_scope)
    inverse = dict(extern_prefix=edit.extern_prefix,
                   edits=[dict(before=a, after=b, label=label) for a, b, label in edit.edits])
    return plan, proofs, inverse
