"""Project a qualified no-clinit batch into current init-map/CINV/diagnostic Source.

Only existing IDs are used. State qualification comes from the independent
initializer selection; constructor Code qualification remains the original
selected-method/Class/Code/actual-COFF boundary. The original SourceV is immutable.
An unavailable method callback leaves a null CINV tuple, so the existing native
provider reports kind20 without inventing a diagnostic row or executable Code.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'original_initializer_runtime_Source_projection_v1'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result)
    return result


I = module('initializer_runtime_selection', ROOT / 'scripts/class-initializer-source.py')
CI = module('initializer_runtime_original_CINV', ROOT / 'scripts/constructor-invocation-source.py')
A, need = I.A, I.need


def edits_apply(original, changes):
    changes = sorted(changes, key=lambda row: row['offset'])
    end = 0
    for row in changes:
        at = row['offset']; need(at >= end and original[at:at + len(row['before'])] == row['before'], 'Ordered exact Source edits')
        end = at + len(row['before'])
    text = original
    for row in reversed(changes):
        at = row['offset']; text = text[:at] + row['after'] + text[at + len(row['before']):]
    delta = 0; inverse = []
    for row in changes:
        inverse.append(dict(row, new_offset=row['offset'] + delta)); delta += len(row['after']) - len(row['before'])
    restored = text
    for row in reversed(inverse):
        at = row['new_offset']; need(restored[at:at + len(row['after'])] == row['after'], 'Complete inverse offset')
        restored = restored[:at] + row['before'] + restored[at + len(row['after']):]
    need(restored == original, 'Whole Source inverse equality')
    return text, inverse


def directory(text, label, count):
    needle = label + '\n'; need(text.count(needle) == 1, 'One current pointer directory')
    begin = text.index(needle) + len(needle); end = begin; rows = []
    for _ in range(count):
        next_end = text.index('\n', end) + 1; line = text[end:next_end]
        need(line.startswith(' QWORD '), 'Complete current QWORD pair directory')
        rows.append((end, line)); end = next_end
    return begin, end, rows


def constructor_headers(text):
    match = re.search(r'^boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,(\d+),(\d+)$', text, re.M)
    need(match is not None, 'Current complete CINV pool header')
    capacity, count = int(match[1]), int(match[2]); needle = 'provider_cinvoke_records LABEL BYTE\n'
    need(text.count(needle) == 1, 'One current CINV Record32 bank')
    at = text.index(needle) + len(needle); rows = []
    pattern = re.compile(r' DWORD (\d+),(\d+),(\d+),(\d+),(\d+),([01])\n QWORD 0\n')
    for _ in range(count):
        match = pattern.match(text, at)
        need(match is not None, 'Every current real CINV32 record')
        rows.append(list(map(int, match.groups()))); at += len(match[0])
    return capacity, rows


def append_imports(text, names, procedure_names):
    existing = set(re.findall(r'^EXTERN (boom_\w+):', text, re.M))
    prefix = ''.join('EXTERN ' + name + ':' + ('PROC' if name in procedure_names else 'BYTE') + '\n' for name in sorted(names - existing))
    return prefix + text, prefix


def code_qualification(X, sources, closure, sourcev, graph, records):
    candidates = [row for row in records if row['available'] and str(row['method']) in closure['selected_methods']]
    unprovided = sorted({row['method'] for row in records if row['available'] and str(row['method']) not in closure['selected_methods']})
    wanted = {f'boom_m{row["method"]}{suffix}' for row in candidates for suffix in ('', '_body')}
    wanted |= {'boom_m' + str(uid) for uid in unprovided}
    owners = I.actual_owners(graph['objects'], wanted, X)
    need(all(not owners['boom_m' + str(uid)] for uid in unprovided), 'Unprovided constructor has no actual current Code or diagnostic callback')
    units = {str(Path(row['object']['path']).resolve()).casefold(): row for row in sourcev['verified_assembly_objects']['units']}
    for path in sorted({Path(ref['path']).parent / 'receipt.json' for ref in graph['objects']}):
        if not path.is_file(): continue
        receipt = X.read('Code_partition/' + str(path), path)
        if receipt.get('scope') == 'source_preserving_parallel_initialization_closure':
            for unit in receipt['units']:
                if I.normalized_ref(unit['object']) in graph['objects']:
                    units[str(Path(unit['object']['path']).resolve()).casefold()] = unit
    cache = {}; qualified = {}; facts = []
    for row in candidates:
        cid, uid = row['owner'], row['method']; selected = closure['selected_methods'][str(uid)]
        catalogue = sources.classes[cid]; raw = sources.raw(catalogue)
        need(raw.methods[row['slot']]['name'] == '<init>', 'Original complete constructor slot')
        method = raw.methods[row['slot']]; code = raw.code(method)
        need(catalogue['method_ids'][row['slot']] == uid and method['descriptor'] == row['descriptor'] and
            method['access'] == row['modifiers'] and code is not None and hashlib.sha256(code['bytes']).hexdigest() == row['code_sha256'],
            'Exact original constructor descriptor/access/Code/UID')
        need(selected == dict(class_id=cid, name='<init>', descriptor=row['descriptor'], code_sha256=row['code_sha256'],
            source_sha256=catalogue['origin']['sha256']) and row['source_sha256'] == catalogue['origin']['sha256'], 'Original executable SourceV method identity')
        actual = []
        for suffix in ('', '_body'):
            name = 'boom_m' + str(uid) + suffix; [owner] = owners[name]
            key = owner['object']['path'].casefold()
            need(key in units and I.normalized_ref(units[key]['object']) == owner['object'], 'Actual constructor owner bound to original Source partition')
            unit = units[key]
            if key not in cache: cache[key] = X.pin('constructor_Code_Source/' + key, unit['assembly']).read_text()
            proc = I.procedure(cache[key], name)
            sha = hashlib.sha256(proc.encode()).hexdigest()
            need(sha == closure['selected_function_sha256'][name], 'Complete normal/body constructor Source unchanged')
            actual.append(dict(symbol=name, owner=owner, assembly=unit['assembly'], function_SHA256=sha))
        qualified[uid] = selected; facts.append(dict(class_id=cid, method=uid, Code_SHA256=row['code_sha256'], actual=actual))
    return qualified, facts, {str(uid): owners['boom_m' + str(uid)] for uid in unprovided}


def project(args):
    X = A.Inputs(); X.pin('runtime_Source_API', __file__); X.pin('initializer_Source_API', I.__file__); X.pin('CINV_Source_API', CI.__file__)
    init_ref = A.artifact(args.initializer_source); initializer, selection = I.validate(args.initializer_source)
    X.pin('initializer_proof', init_ref)
    for index, ref in enumerate(initializer['inputs']): X.pin('initializer_input/' + str(index), ref)
    X.pin('initializer_selection', initializer['selection']); init_asm = X.pin('initializer_assembly', initializer['assembly']).read_text()
    state = X.read('current_state', initializer['current_state']); graph = X.read('actual_parent', ROOT / state['graph'])
    need(graph['verified'] and graph['namespace'] == initializer['namespace'] and len(graph['objects']) == state['objects'], 'Actual current graph and exact original namespace')
    ns = X.read('namespace', initializer['namespace']); plans = X.read('runtime_source_plans', args.runtime_plans)
    roles = {row['role']: row for row in graph['changed_units']}
    dispatch, diag, current_ci = [roles[name] for name in ('selected-dispatch', 'remaining-original-diagnostics', 'normal-ConstructorInvoke-capacity')]
    for row in (dispatch, diag, current_ci):
        need(graph['objects'].count(row['object']) == 1, 'One current actual role object')
        X.pin('current_object/' + row['role'], row['object'])
    planned = next(row for row in plans['units'] if row['role'] == 'selected-dispatch')
    old_dispatch = X.pin('current_Source/dispatch', dispatch['assembly']).read_text()
    need(X.pin('planned_Source/dispatch', planned['assembly']).read_text() == old_dispatch, 'Planned selected-dispatch equals current actual machine source')
    old_diag = X.pin('current_Source/diagnostic', diag['assembly']).read_text()
    ci_text = X.pin('current_Source/CINV', current_ci['assembly']).read_text()
    need('ci_pending:\n mov rax,QWORD PTR [rcx+8]\n test rax,rax\n jz ci_unlinked\n' in ci_text and
         'ci_unlinked:\n mov DWORD PTR [rbx],20\n jmp ci_zero\n' in ci_text, 'Current CINV null site/null callback really rejects with kind20')
    capacity, headers = constructor_headers(ci_text); need(capacity == ns['type_capacity'], 'Current CINV global capacity')
    model = X.read('original_complete_CINV_model', args.constructor_model)
    need(len(headers) >= len(model['records']), 'Original CINV prefix and retained derived tail')
    for header, row in zip(headers, model['records']):
        need(header == [row['owner'], row['slot'], row['method'], row['modifiers'], len(row['parameters']), int(row['available'])], 'Entire original CINV32 prefix metadata join')
    batch = {row['class_id']: row for row in selection['records']}
    finite = [(index, row) for index, row in enumerate(model['records']) if row['owner'] in batch]
    closure = X.read('original_Source_selection', Path(initializer['original_selection']) / 'closure.json')
    sourcev = X.read('original_SourceV', Path(initializer['original_selection']) / 'selection-verification.json')
    sources = I.L.Sources(Path(closure['batch']), Path(closure['plan']))
    methods, method_facts, unprovided_owners = code_qualification(X, sources, closure, sourcev, graph, [row for _, row in finite])
    _, _, init_rows = directory(old_dispatch, 'boom_java_class_initialization_map LABEL QWORD', capacity)
    _, _, ctor_rows = directory(old_dispatch, 'boom_provider_constructor_selected_sites LABEL QWORD', len(headers))
    changes = []
    for cid in sorted(batch):
        offset, before = init_rows[cid]
        need(before == f' QWORD 0,OFFSET boom_batch_initialize_{cid}\n', 'Only an actual unselected Class initialization mapping may change')
        changes.append(dict(offset=offset, before=before, after=f' QWORD OFFSET boom_class{cid},0\n', role='source_qualified_initialization_map', class_id=cid))
    finite_model = dict(model, records=[row for _, row in finite])
    rendered, pending_methods, pending_classes, ready = CI.selected_sites(finite_model, batch, methods)
    need(not pending_classes, 'Every finite site owner is independently initialization-qualified')
    need(pending_methods == {int(uid) for uid in unprovided_owners}, 'All pending methods have proved absent current callbacks')
    def renamed(match):
        return 'provider_cinvoke_' + match[1] + str(finite[int(match[2])][0])
    rendered = re.sub(r'provider_cinvoke_(site|params)(\d+)\b', renamed, rendered)
    header = 'boom_provider_constructor_selected_sites LABEL QWORD\n'
    start = rendered.index(header) + len(header); lines = rendered[start:].splitlines(keepends=True)
    for local, (_, row) in enumerate(finite):
        if row['method'] in pending_methods:
            need(lines[local] == f' QWORD 0,OFFSET boom_m{row["method"]}\n', 'Exact formal unqualified-method callback proposal')
            lines[local] = ' QWORD 0,0\n'
    extra = ''.join(lines[len(finite):])
    for local, (index, row) in enumerate(finite):
        offset, before = ctor_rows[index]; after = lines[local]
        expected = f' QWORD 0,OFFSET boom_batch_initialize_{row["owner"]}\n' if row['available'] else ' QWORD 0,0\n'
        need(before == expected, 'Current finite CINV row has no prior actual selected site')
        if before != after: changes.append(dict(offset=offset, before=before, after=after, role='finite_CINV_selected_row', index=index, UID=row['method']))
    need(old_dispatch.count('\nEND\n') == 1, 'One complete selected-dispatch TU')
    end = old_dispatch.index('\nEND\n')
    changes.append(dict(offset=end, before='', after='\n.const\n' + extra, role='finite_new_Site64_Param16'))
    new_dispatch, dispatch_inverse = edits_apply(old_dispatch, changes)
    names = {'boom_class' + str(cid) for cid in batch}
    names |= set(re.findall(r'\bboom_(?:class|layout|m|t)\d+\b', extra))
    names |= set(re.findall(r'\bboom_(?:class|layout|m|t)\d+\b', ''.join(row['after'] for row in changes)))
    new_dispatch, prefix = append_imports(new_dispatch, names, {name for name in names if re.fullmatch(r'boom_m\d+', name)})
    diag_changes = []
    for cid, row in sorted(batch.items()):
        if not row['has_initialization_work']: continue
        symbol = 'boom_batch_initialize_' + str(cid)
        proc = I.procedure(old_diag, symbol)
        match = re.fullmatch(re.escape(symbol) + r' PROC\n lea rdx,boom_diagnostic_row(\d+)\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n' + re.escape(symbol) + r' ENDP\n', proc)
        need(match is not None, 'Retire only an original initialization diagnostic thunk')
        record = f'boom_diagnostic_row{match[1]} DWORD {match[1]},5,{cid},0,0,0\n'
        need(old_diag.count(record) == 1, 'Original category5/Class diagnostic row stays immutable')
        before = 'PUBLIC ' + symbol + '\n' + proc; need(old_diag.count(before) == 1, 'One complete retired initialization thunk')
        diag_changes.append(dict(offset=old_diag.index(before), before=before,
            after=f'; Original no-clinit Source supplies {symbol}.\n BYTE 19 DUP(090h)\n', role='retired_initializer_diagnostic', class_id=cid, diagnostic_row=int(match[1])))
    need(old_diag.count('\nEND\n') == init_asm.count('\nEND\n') == 1, 'Complete old/new Source translation units')
    append = init_asm.removeprefix('option casemap:none\n').removesuffix('\nEND\n')
    imports = re.findall(r'^EXTERN (\w+):([^\n]+)\n', append, re.M)
    append = re.sub(r'^EXTERN \w+:[^\n]+\n', '', append, flags=re.M)
    definitions = set(re.findall(r'(?m)^(\w+)(?::|\s+(?:PROC|LABEL|DWORD|QWORD|BYTE|WORD)\b)', append))
    need(not (definitions & {name for name, _ in imports}), 'Input initializer Source has no EXTERN/local-definition conflict')
    at = old_diag.index('\nEND\n'); diag_changes.append(dict(offset=at, before='', after='\n' + append, role='complete_qualified_descriptor_storage_and_initializer_append'))
    new_diag, diag_inverse = edits_apply(old_diag, diag_changes)
    existing = {name: kind for name, kind in re.findall(r'^EXTERN (\w+):([^\n]+)$', new_diag, re.M)}
    diag_prefix = ''
    for name, kind in imports:
        need(name not in existing or existing[name] == kind, 'Compatible complete EXTERN declaration')
        if name not in existing: diag_prefix += 'EXTERN ' + name + ':' + kind + '\n'; existing[name] = kind
    new_diag = diag_prefix + new_diag
    linear = X.module('linear_complete_procedures', ROOT / '.boom/findops-shared-lambda-batch-source-v700-a/support-linear-procedures.py')
    oldp, newp = linear.procedures(old_dispatch), linear.procedures(new_dispatch)
    need(oldp == newp, 'Every original dispatch/native procedure remains byte-for-byte equal')
    oldp, newp = linear.procedures(old_diag), linear.procedures(new_diag)
    retired = {'boom_batch_initialize_' + str(cid) for cid, row in batch.items() if row['has_initialization_work']}
    need(set(oldp) - set(newp) == set() and all(newp[name] == value for name, value in oldp.items() if name not in retired), 'Every unrelated complete diagnostic/native procedure remains exact')
    return dict(namespace=initializer['namespace'], actual_parent=X.refs['actual_parent'], initializer=init_ref,
        units=[dict(role=dispatch['role'], text=new_dispatch, previous_object=dispatch['object'], original_assembly=dispatch['assembly']),
               dict(role=diag['role'], text=new_diag, previous_object=diag['object'], original_assembly=diag['assembly'])],
        Source_inverse=dict(verified=True, dispatch_edits=dispatch_inverse, dispatch_EXTERN_prefix=prefix,
            diagnostic_edits=diag_inverse, diagnostic_EXTERN_prefix=diag_prefix, complete_whole_Source_inverse=True,
            all_unrelated_complete_PROCs_equal=True, original_CINV_count=len(model['records']), current_CINV_count=len(headers),
            retained_tail_records=len(headers)-len(model['records']), old_Site64_Param16_body_byte_equal=True),
        selection=dict(StateQualified=sorted(batch), MethodQualified=sorted(methods), constructor_Code=method_facts,
            affected_ctor_indices=[index for index, _ in finite], ready_ctor_indices=[finite[index][0] for index in ready],
            pending_ctor_methods=sorted(pending_methods), unavailable_ctor_indices=[index for index, row in finite if not row['available']],
            unprovided_ctor_methods=sorted(pending_methods), unprovided_ctor_target_owners=unprovided_owners,
            unprovided_constructor_policy='no diagnostic callback provided; native kind20',
            original_SourceV_changed=False, namespace_extended=False, new_Java_IDs=0, root_span=initializer['root_span'], primitive_static_cells=initializer['primitive_static_cells']),
        inputs=list(X.refs.values()))


def prepare(args):
    out = args.output.resolve(); need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored runtime Source output')
    value = project(args); out.mkdir(parents=True)
    units = []
    for unit in value['units']:
        assembly = A.save(out / (unit['role'] + '.asm'), unit['text'])
        units.append(dict(role=unit['role'], assembly=assembly, previous_object=unit['previous_object'], original_assembly=unit['original_assembly']))
    inverse = A.save(out / 'Source-inverse.json', value['Source_inverse']); selection = A.save(out / 'selection.json', value['selection'])
    need(all(A.artifact(ref['path']) == ref for ref in value['inputs']), 'Complete Source inputs before/after equal')
    handoff = A.save(out / 'handoff.json', dict(schema=SCHEMA, verified=True, source_only=True, namespace=value['namespace'],
        actual_parent=value['actual_parent'], initializer_source=value['initializer'], units=units, Source_inverse=inverse, selection=selection,
        inputs=value['inputs'], inputs_before_after_equal=True, namespace_or_Java_ID_extension=False,
        required_Entry_root_registration=value['selection']['root_span'], ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False))
    print(json.dumps(dict(verified=True, handoff=handoff, units=units, ready_constructors=len(value['selection']['ready_ctor_indices']))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--initializer-source', type=Path, required=True)
    parser.add_argument('--runtime-plans', type=Path, required=True)
    parser.add_argument('--constructor-model', type=Path, default=ROOT / '.boom/runtime-providers/ps-free-source-epoch/normal-constructor-invocation-v1/constructor-invocation.json')
    parser.add_argument('--output', type=Path, required=True)
    prepare(parser.parse_args())
