"""Bind the JNA allocator and its matching release and fill methods to Owner128."""
import hashlib
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('jna_memory_ids', Path(__file__).with_name('jna-init-ids-assembly.py'))
IDS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IDS)
J, require = IDS.J, IDS.require
KERNEL = J.PROVIDERS / 'jna_memory.asm.inc'
SERVICE = 'boom_jna_memory_service'
OWNER = 'boom_main_native_memory_owner'
MEMORY = 'boom_native_memory_service'
METHODS = (
    ('malloc', '(J)J', 265, 'com/sun/jna/Memory', '(J)J'),
    ('free', '(J)V', 265, 'com/sun/jna/Memory', '(J)V'),
    ('setMemory', '(Lcom/sun/jna/Pointer;JJJB)V', 264, 'com/sun/jna/Pointer', '(JJB)V'),
)


def _unique(cls, raw, name, desc):
    hits = [(uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)
            if (m['name'], m['descriptor']) == (name, desc)]
    require(len(hits) == 1, 'Ambiguous JNA method')
    return hits[0]


def _call(raw, code, name, desc):
    member = dict(owner=J.OWNER, name=name, descriptor=desc, interface=False)
    calls = [op for op in J.I.stream(code['bytes']) if op['opcode'] == 184
             and raw.member(op['operand']['Constant']) == member]
    require(len(calls) == 1, 'Expected a single direct call to the original native declaration')
    return [calls[0], member]


def qualify(summary, sources, selection, dispatch, ids, stop, linked, trace, diagnostics, library):
    """Prove all three declarations and call sites. Only malloc has an observed stop."""
    IDS.validate(ids)
    require(hashlib.sha256(dispatch).hexdigest() == J.SOURCES['dispatch.c']
            and library['digest']['sha256'] == J.JAR_SHA, 'Wrong JNA release')
    states = {row['class_id']: row for row in selection['selected_classes']}
    raw = {}
    for name in dict.fromkeys([J.OWNER, *(m[3] for m in METHODS)]):
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['name'] == name and cls['origin']['loader'] == 'vanilla-application'
                and cls['origin']['source_id'] == J.JAR and not cls['origin'].get('generated'),
                'Original JNA application class required')
        blob, refs = J.A.original_class(summary, cls)
        state = states.get(cls['id'])
        require(state and state['name'] == name and refs == [library]
                and hashlib.sha256(blob).hexdigest() == cls['origin']['sha256'] == state['source_sha256'],
                'JNA class bytes or retained class state changed')
        raw[name] = cls, J.I.Source(blob)
    native, definition = raw[J.OWNER]
    cid = native['id']
    init = ids['entry']
    require(init['class_id'] == cid and init['class_sha256'] == native['origin']['sha256']
            and selection['selected_runtime_provider_natives'][str(init['method'])]['family'] == 'jna_init_ids',
            'JNA.initIDs must be installed first')
    require(stop['verified'] and linked['verified'] and not stop['next_is_original_Java_Code_gap']
            and stop['actual_build'] == linked['actual_build'] and stop['actual_PE'] == linked['actual_PE']
            and stop['target'] == linked['target'], 'Original JNA allocation stop required')
    diag = stop['diagnostic']
    entries, callers = [], []
    for op, (name, desc, access, owner, signature) in enumerate(METHODS, 3):
        uid, m = _unique(native, definition, name, desc)
        require(m['access'] == access and definition.code(m) is None and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives'], 'Wrong or already bound native')
        entry = dict(method=uid, class_id=cid, owner=J.OWNER, name=name, descriptor=desc,
                     access=access, class_sha256=init['class_sha256'], loader='vanilla-application',
                     source_id=J.JAR, operation=op, diagnostic_row=None)
        cls, caller = raw[owner]
        caller_id, method = _unique(cls, caller, name, signature)
        code = caller.code(method)
        require(code and bool(method['access'] & 8) == (op != 5), 'Wrong Java wrapper')
        site = dict(UID=caller_id, Class=owner, name=name, descriptor=signature,
                    invocation=_call(caller, code, name, desc))
        symbol = f'boom_m{uid}'
        require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong native frame')
        if op == 3:
            target = stop['target']
            require((target['UID'], target['ClassID'], target['Class'], target['name'], target['descriptor'],
                     target['access'], target['Code_length'], target['origin']) ==
                    (uid, cid, J.OWNER, name, desc, access, None, native['origin'])
                    and linked['caller'] == site and str(caller_id) in selection['selected_methods'],
                    'The observed call does not identify this malloc')
            row = linked['diagnostic']
            words = [row, 2, cid, uid, site['invocation'][0]['operand']['Constant'], 184]
            require(diag['row'] == row and diag['DWORDs'] == words and diag['canonical_symbol'] == symbol
                    and symbol in selection['unprovided_diagnostic_symbols']
                    and [int(hit[2]) for hit in J.Z.STUB.finditer(diagnostics) if hit[1] == symbol] == [row]
                    and diagnostics.count(f'boom_diagnostic_row{row} DWORD ' + ','.join(map(str, words)) + '\n') == 1,
                    'Wrong allocation diagnostic or constant pool entry')
            entry['diagnostic_row'] = row
        else:
            require(symbol not in selection['unprovided_diagnostic_symbols']
                    and f'PUBLIC {symbol}\n' not in diagnostics, 'An extra method has an existing diagnostic')
        entries.append(entry)
        callers.append(site)
    proof = dict(verified=True, entries=entries, callers=callers, class_id=cid, class_sha256=init['class_sha256'],
                 observed_method=entries[0]['method'], native_executed=False, full_game_ready=False)
    validate(proof)
    return proof


def validate(proof):
    rows = proof['entries']
    require(proof['verified'] and len(rows) == len(proof['callers']) == len(METHODS)
            and len({r['method'] for r in rows}) == len(rows)
            and proof['observed_method'] == rows[0]['method'], 'Separate JNA methods required')
    for op, (row, caller, method) in enumerate(zip(rows, proof['callers'], METHODS, strict=True), 3):
        name, desc, access, owner, signature = method
        require((row['owner'], row['class_id'], row['name'], row['descriptor'], row['access'], row['operation'],
                 row['loader'], row['source_id'], row['class_sha256']) ==
                (J.OWNER, proof['class_id'], name, desc, access, op, 'vanilla-application', J.JAR, proof['class_sha256'])
                and type(row['method']) is int and row['method'] > 0
                and (type(row['diagnostic_row']) is int and row['diagnostic_row'] > 0
                     if op == 3 else row['diagnostic_row'] is None), 'Conflicting JNA native binding')
        insn, member = caller['invocation']
        require((caller['Class'], caller['name'], caller['descriptor']) == (owner, name, signature)
                and insn['opcode'] == 184 and insn['operand']['Constant'] > 0 and
                member == dict(owner=J.OWNER, name=name, descriptor=desc, interface=False),
                'Wrong original JNA wrapper call')


def project(previous, proof):
    """Extend the selected library without altering the existing loader or ID services."""
    validate(proof)
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and all(p.read_text('utf8') in previous for p in [*J.KERNELS, IDS.KERNEL]),
            'Expected the original library with ID support')
    imports = {OWNER: 'BYTE', MEMORY: 'PROC'}
    extra = KERNEL.read_text('utf8') + '\n'
    for e in proof['entries']:
        uid = e['method']
        require(f'boom_m{uid} PROC' not in previous and f'boom_m{uid}_native PROC' not in previous,
                'Duplicate native entry')
        imports[f'boom_trace_method{uid}'] = 'BYTE'
        extra += f'PUBLIC boom_m{uid},boom_m{uid}_native\n'
        extra += J.R.native_adapter(uid, e['class_id'], J.MODULE, SERVICE, e['operation'])
    require(all(f'EXTERN {n}:' not in previous for n in imports), 'Duplicate memory import')
    lines = ''.join(f'EXTERN {n}:{kind}\n' for n, kind in sorted(imports.items()))
    return header + lines + previous[len(header):-4] + extra + 'END\n'


def install(selection, proof, reference, retirement):
    validate(proof)
    first = proof['entries'][0]
    symbol = f"boom_m{first['method']}"
    natives = dict(selection['selected_runtime_provider_natives'])
    stops = set(selection['unprovided_diagnostic_symbols'])
    require([(r['symbol'], r['row']) for r in retirement['retired']] == [(symbol, first['diagnostic_row'])]
            and symbol in stops, 'Only the observed malloc stop may be retired')
    stops.remove(symbol)
    for row in proof['entries']:
        key = str(row['method'])
        require(key not in natives and key not in selection['selected_methods'] and 'boom_m' + key not in stops,
                'Conflicting native provider or Java method')
        natives[key] = dict(row, family='jna_memory', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=sorted(stops))
