"""Qualify Object[] VarHandle access sites in the original AtomicReferenceArray class.

The private static final handle must come from arrayElementVarHandle(Object[].class).
The Java array implementation owns bounds, casts, memory ordering and exceptions.
Only the signature-polymorphic adapter is emitted here.
"""
from collections import Counter
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('array_access_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
ACCESS = _load('varhandle-reference-access-source')
DELTA = _load('original-source-delta')
D = ENTRY.DIAG
require = ENTRY.require
HOST = 'java/util/concurrent/atomic/AtomicReferenceArray'
HOLDER = 'java/lang/invoke/VarHandle'
FAMILY = HOLDER + 'References$Array'
HANDLE = 'L' + HOLDER + ';'
OBJECT = 'Ljava/lang/Object;'
ARRAY = '[' + OBJECT
WRAPPERS = {'get': 'getVolatile', 'set': 'setVolatile', 'lazySet': 'setRelease',
            'getPlain': 'get', 'setPlain': 'set', 'getOpaque': 'getOpaque',
            'setOpaque': 'setOpaque', 'getAcquire': 'getAcquire', 'setRelease': 'setRelease'}


def _reports(runs, argc):
    baseline, receipts = None, {}
    for tag, receipt, obs, report in ENTRY._entries(runs, 86, argc):
        fields = D.ROUTE.rows(report)
        failures = ENTRY._failures(obs, 0xb001)
        require(not fields['distinct'] and fields['main'] == obs['first_diagnostic_row'] == obs['main_source_row']
                and len(failures) == obs['class_failures']['failed'] == len({r['class_id'] for r in failures}),
                'Inconsistent array access diagnostic')
        identity = obs['actual_build'], obs['actual_PE'], fields, failures
        if baseline is None:
            baseline = identity
        require(baseline == identity, 'Different array access stops')
        receipts[tag] = receipt
    build, image, fields, failures = baseline
    context = fields['context']
    site = context
    if failures:
        depth = max(r['depth'] for r in failures)
        deepest = [r for r in failures if r['depth'] == depth]
        require(len(deepest) == 1 and depth > context['depth'], 'Ambiguous nested array access')
        site = deepest[0]
    return dict(verified=True, actual_build=build, actual_PE=image, original_Context=context, site=site,
                failures=failures, routing=fields, corroboration=receipts, before_main=False,
                implementation_observed=False, full_game_ready=False)


def _jdk(classes, name):
    result = [c for c in classes if c and c['name'] == name and c['origin']['loader'] == 'bootstrap']
    require(len(result) == 1 and result[0]['origin']['source_id'] == 'jdk:java.base'
            and not result[0]['origin'].get('generated'), 'Expected original java.base class ' + name)
    return result[0]


def _body(raw, name, descriptor, access):
    matches = [m for m in raw.methods if (m['name'], m['descriptor']) == (name, descriptor)]
    require(len(matches) == 1 and matches[0]['access'] == access, 'Unexpected access wrapper ' + name)
    body = raw.code(matches[0])
    require(body and not body['handlers'], 'Unexpected wrapper exception handlers')
    return body['bytes']


def _constant(code, offset):
    return int.from_bytes(code[offset:offset + 2], 'big')


def _initializer(raw):
    code = _body(raw, '<clinit>', '()V', 8)
    require(len(code) == 9 and code[0] == 18 and code[2] == 184 and code[5] == 179 and code[8] == 177
            and raw.class_name(code[1]) == ARRAY, 'Expected Object[] class literal')
    factory = raw.member(_constant(code, 3))
    field = raw.member(_constant(code, 6))
    require(factory == dict(owner='java/lang/invoke/MethodHandles', name='arrayElementVarHandle',
                            descriptor='(Ljava/lang/Class;)' + HANDLE, interface=False)
            and field == dict(owner=HOST, name='AA', descriptor=HANDLE), 'Wrong array element handle factory')
    fields = raw.fields
    slots = [i for i, f in enumerate(fields) if (f['name'], f['descriptor'], f['access']) == ('AA', HANDLE, 26)]
    require(len(slots) == 1 and sum((f['name'], f['descriptor'], f['access']) == ('array', ARRAY, 18)
                                    for f in fields) == 1, 'Unexpected array wrapper fields')
    return slots[0], field


def _descriptor(mode):
    return OBJECT + ')V' if mode.startswith('set') else ')' + OBJECT


def _wrapper(raw, name, mode, field):
    suffix = _descriptor(mode)
    descriptor = '(I' + suffix
    code = _body(raw, name, descriptor, 17)
    write = mode.startswith('set')
    pc = 9 if write else 8
    require(len(code) == pc + 4 and code[0] == 178 and code[3:5] == bytes([42, 180])
            and code[7:pc] == (bytes([27, 44]) if write else bytes([27]))
            and code[pc] == 182 and code[-1] == (177 if write else 176), 'Unexpected array operand order')
    require(raw.member(_constant(code, 1)) == field
            and raw.member(_constant(code, 5)) == dict(owner=HOST, name='array', descriptor=ARRAY),
            'Wrong handle or backing array')
    cp = _constant(code, pc + 1)
    member = raw.member(cp)
    require(member == dict(owner=HOLDER, name=mode, descriptor='(' + ARRAY + 'I' + suffix, interface=False),
            'Different array access mode or descriptor')
    return descriptor, pc, cp, member


def _contracts(sources, selection, read_class):
    host, holder, enum, family = [_jdk(sources.classes, name)
                                  for name in (HOST, HOLDER, HOLDER + '$AccessMode', FAMILY)]
    modes = ACCESS.modes(holder, read_class(holder), enum, read_class(enum))
    raw = ACCESS.original(host, read_class(host))
    array = ACCESS.original(family, read_class(family))
    slot, field = _initializer(raw)
    pending = set(selection['unprovided_diagnostic_symbols'])
    sites = {}
    for name, mode in WRAPPERS.items():
        descriptor, pc, cp, member = _wrapper(raw, name, mode, field)
        label = f"boom_batch_call_{host['id']}_{cp}_182"
        if label not in pending:
            continue
        caller = ACCESS.provided(host, raw, name, descriptor, selection)
        target = ACCESS.provided(family, array, mode, '(' + HANDLE + OBJECT + 'I' + _descriptor(mode), selection)
        require(target['access'] == 8 and target['symbol'] not in pending, 'Missing static array implementation')
        contract = dict(label=label, constant=cp, member=member, mode=modes[mode], target=target,
                        handle=f"boom_s{host['id']}_{slot}", layout=f"boom_layout{family['id']}",
                        host=host['id'], occurrences=[])
        row = sites.setdefault(label, contract)
        require(row['member'] == member and row['target'] == target, 'Conflicting shared array constant')
        row['occurrences'].append(dict(caller=caller, PC=pc))
    return sites


def _diagnostics(assembly, owner, sites):
    require(owner['role'] == 'remaining-original-diagnostics' and sites, 'Expected array access diagnostics')
    counts = Counter(m[1] for m in D.STUBS.PUBLIC.finditer(assembly) if m[1] in sites)
    require(counts == {k: 1 for k in sites}, 'Duplicate or absent public array symbol')
    by_row = {}
    for match in D.STUBS.STUB.finditer(assembly):
        label, number = match[1], int(match[2])
        if label in sites:
            require(number not in by_row, 'Aliased array access diagnostic')
            by_row[number] = label
    require(len(by_row) == len(sites) and set(by_row.values()) == set(sites), 'Missing array access stub')
    result = {}
    for match in D.ROW.finditer(assembly):
        number = int(match[1])
        if number not in by_row:
            continue
        label = by_row[number]
        s = sites[label]
        words = [int(w) for w in match[2].split(',')]
        require(label not in result and any(words == [number, 3, s['host'], c['caller']['uid'], s['constant'], 182]
                                           for c in s['occurrences'])
                and match[3] == f'OFFSET boom_diagnostic_label{number},OFFSET boom_diagnostic_source{number},0',
                'Different array access source diagnostic')
        result[label] = dict(row=number, DWORDs=words, actual_owner=owner, canonical_symbol=label)
    require(result.keys() == sites.keys(), 'Missing array access source row')
    return result


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1):
    """Select a complete read/write cohort and retain a separate observed instruction."""
    stop = _reports(runs, argc)
    site = stop['site']
    sites = _contracts(sources, selection, read_class)
    diagnostics = _diagnostics(assembly, owner, sites)
    hits = [key for key, s in sites.items() for c in s['occurrences']
            if c['caller']['uid'] == site['UID'] and c['PC'] == site['PC']]
    require(len(hits) == 1 and diagnostics[hits[0]]['row'] == stop['routing']['main'],
            'Reported array access differs from original Code')
    label = hits[0]
    stop.update(diagnostic=diagnostics[label], observed_symbol=label, next_source_kind='array-varhandle-access')
    request = dict(verified=True, sites=sites, diagnostics=diagnostics, observed_symbol=label,
                   original_method_roots=[], new_Java_IDs=0, linked=False, executed=False, full_game_ready=False)
    return dict(kind='array-varhandle-access', stop=stop, request=request, routing=stop['routing'], native=None)


def _emit(sites):
    imports = {'boom_heap_ptr': 'QWORD', 'boom_heap_contains': 'PROC', 'boom_object_check': 'PROC'}
    functions = []
    for label, site in sites.items():
        cell, layout, target = site['handle'], site['layout'], site['target']['symbol']
        imports.update({cell: 'QWORD', layout: 'BYTE', target: 'PROC'})
        functions.append(f"""PUBLIC {label}
{label} PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 test rcx,rcx
 jz {label}_zero
 cmp DWORD PTR [rcx],0
 jne {label}_zero
 cmp QWORD PTR [rcx+16],0
 jne {label}_zero
 test rdx,rdx
 jz {label}_bad
 mov rax,QWORD PTR [rdx]
 test rax,rax
 jz {label}_null
 cmp rax,QWORD PTR [{cell}]
 jne {label}_bad
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rax
 call boom_heap_contains
 mov rcx,QWORD PTR [rsp+32]
 test eax,eax
 jz {label}_bad
 mov r8,rcx
 mov rdx,QWORD PTR [rsp+40]
 mov rcx,QWORD PTR [rdx]
 lea rdx,{layout}
 call boom_object_check
 test rax,rax
 jz {label}_zero
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 add rsp,56
 jmp {target}
{label}_null:
 mov DWORD PTR [rcx],4
 jmp {label}_zero
{label}_bad:
 mov DWORD PTR [rcx],7
{label}_zero:
 xor eax,eax
 add rsp,56
 ret
{label} ENDP
""")
    header = 'option casemap:none\n' + ''.join(f'EXTERN {k}:{v}\n' for k, v in sorted(imports.items()))
    return dict(assembly=header + '.code\n' + ''.join(functions) + 'END\n',
                imports=sorted(imports), exports=sorted(sites))


def project(sources, selection, runs, owner, assembly, read_class, batch, *, argc=1):
    """Recheck immutable inputs before replacing the exact outstanding diagnostic stubs."""
    expected = prepare(sources, selection, runs, owner, assembly, read_class, argc=argc)
    require(expected == batch, 'Array access plan changed')
    unit = _emit(expected['request']['sites'])
    labels = unit['exports']
    pending = selection['unprovided_diagnostic_symbols']
    require(all(pending.count(label) == 1 for label in labels) and not set(unit['imports']).intersection(pending),
            'Missing diagnostic or unresolved array implementation')
    after, undo = D.STUBS.retire(assembly, labels, factories=set(), allowed_missing=set())
    require(D.STUBS.restore(after, undo) == assembly, 'Array access retirement is not reversible')
    updated = dict(selection, unprovided_diagnostic_symbols=[k for k in pending if k not in labels])
    delta = DELTA.source_difference(selection, updated)
    require(delta['removed_diagnostic_symbols'] == labels
            and delta['changed_top_level_keys'] == ['unprovided_diagnostic_symbols'],
            'Unexpected array access selection delta')
    return updated, after, undo, delta, unit
