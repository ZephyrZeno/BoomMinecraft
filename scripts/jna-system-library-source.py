"""Bind the original JNA open/close declarations and pinned Windows module names."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import zipfile


spec = importlib.util.spec_from_file_location('jna_memory', Path(__file__).with_name('jna-memory-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
J, require = M.J, M.require
KERNEL = J.PROVIDERS / 'jna_system_library.asm.inc'
SERVICE, DRAIN, REPORT = ('boom_jna_system_' + k for k in ('service', 'drain', 'report'))
REPORT_FILE = 'boom-jna-system.bin'
PLATFORM = 'ae4caceb3840730c2537f9b7fb55a01baba580286b4122951488bcee558c2449'
DECLARATIONS = (('open', '(Ljava/lang/String;I)J'), ('close', '(J)V'))
# The Java names come from the platform jar. No user-controlled path or
# arbitrary Java string becomes a Windows loader argument.
MODULES = (
    ('Kernel32', 'kernel32'), ('NtDll', 'ntdll'), ('Advapi32', 'advapi32'),
    ('Cfgmgr32', 'cfgmgr32'), ('Crypt32', 'crypt32'), ('GDI32', 'gdi32'),
    ('IPHlpAPI', 'iphlpapi'), ('Mpr', 'mpr'), ('Netapi32', 'netapi32'),
    ('Ole32', 'ole32'), ('OleAuto', 'oleaut32'), ('Pdh', 'pdh'),
    ('PowrProf', 'powrprof'), ('Psapi', 'psapi'), ('SetupApi', 'setupapi'),
    ('Shell32', 'shell32'), ('Shlwapi', 'shlwapi'), ('User32', 'user32'),
    ('Version', 'version'), ('Wevtapi', 'wevtapi'), ('Wininet', 'wininet'),
    ('Winsock2', 'ws2_32'), ('Winspool', 'winspool.drv'), ('Wtsapi32', 'wtsapi32'),
)


def names(platform):
    require(platform['digest']['sha256'] == PLATFORM, 'Different JNA Platform release')
    rows = []
    with zipfile.ZipFile(J.A.checked(platform)) as jar:
        for owner, name in MODULES:
            path = 'com/sun/jna/platform/win32/' + owner + '.class'
            blob = jar.read(path)
            raw = J.I.Source(blob)
            constants = [raw.text(item[1]) for item in raw.cp if item and item[0] == 8]
            original, = [s for s in constants if s.isascii() and s.lower() == name]
            rows.append(dict(path=path, original=original, name=name, sha256=hashlib.sha256(blob).hexdigest()))
    return rows


def records():
    for _, name in MODULES:
        full = name if '.' in name else name + '.dll'
        require(0 < len(name) <= len(full) < 20, 'Invalid system library record')
        yield (len(name), len(full), *map(ord, full), *([0] * (20 - len(full))))


def qualify(summary, sources, selection, observation, routing, trace, bank, library, platform, dispatch):
    require(library['digest']['sha256'] == J.JAR_SHA
            and hashlib.sha256(dispatch).hexdigest() == J.SOURCES['dispatch.c'], 'Different JNA version')
    require(observation['verified'] and routing['verified'] and not observation['next_is_original_Java_Code_gap']
            and routing['main'] == observation['diagnostic']['row'] == observation['main_row']
            and routing['execution'] == observation['actual_execution']
            and routing['actual_PE'] == observation['actual_PE']
            and routing['actual_build'] == observation['actual_build'], 'Expected the main-thread open stop')
    states = {r['class_id']: r for r in selection['selected_classes']}

    def original(owner):
        cls = sources.lookup('vanilla-application', owner)
        require(cls and cls['origin']['source_id'] == J.JAR and cls['name'] == owner
                and cls['origin']['loader'] == 'vanilla-application', 'Unexpected native caller')
        blob, refs = J.A.original_class(summary, cls)
        require(refs == [library] and cls['origin']['sha256'] == hashlib.sha256(blob).hexdigest()
                == states[cls['id']]['source_sha256'], 'Original class or library changed')
        return cls, J.I.Source(blob)

    native, raw = original(J.OWNER)
    cid = native['id']
    entries = []
    for op, (name, desc) in enumerate(DECLARATIONS, 6):
        uid, method = M._unique(native, raw, name, desc)
        symbol = f'boom_m{uid}'
        require(method['access'] == 264 and raw.code(method) is None and str(uid) not in selection['selected_methods']
                and str(uid) not in selection['selected_runtime_provider_natives'], 'Expected a static native method')
        require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                            f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong native trace')
        row = None
        if op == 6:
            target = observation['target']
            diag = observation['diagnostic']
            row = diag['row']
            require(target['UID'] == uid and target['ClassID'] == cid and target['origin'] == native['origin']
                    and (target['Class'], target['name'], target['descriptor'], target['access'], target['Code_length'])
                    == (J.OWNER, name, desc, 264, None)
                    and routing['requests'][0]['target'] == target and routing['requests'][0]['kind'] == 'native',
                    'Conflicting Native.open declaration')
            require(diag['canonical_symbol'] == symbol and diag['DWORDs'] == [row, 2, cid, uid, 73, 184]
                    and symbol in selection['unprovided_diagnostic_symbols']
                    and [int(m[2]) for m in J.Z.STUB.finditer(bank) if m[1] == symbol] == [row],
                    'Unexpected main diagnostic symbol')
        else:
            require(symbol not in selection['unprovided_diagnostic_symbols'] and
                    f'PUBLIC {symbol}\n' not in bank, 'Existing close entry')
        entries.append(dict(method=uid, class_id=cid, owner=J.OWNER, name=name, descriptor=desc, access=264,
                            class_sha256=native['origin']['sha256'], loader='vanilla-application',
                            source_id=J.JAR, operation=op, diagnostic_row=row))

    callers = []
    for owner, entry in zip(('com/sun/jna/NativeLibrary', 'com/sun/jna/NativeLibrary$NativeLibraryDisposer'),
                            entries, strict=True):
        cls, reader = original(owner)
        member = dict(owner=J.OWNER, name=entry['name'], descriptor=entry['descriptor'], interface=False)
        for uid, method in zip(cls['method_ids'], reader.methods, strict=True):
            body = reader.code(method)
            if body is None:
                continue
            for op in J.I.stream(body['bytes']):
                if op['opcode'] != 184 or reader.member(op['operand']['Constant']) != member:
                    continue
                selected = selection['selected_methods'].get(str(uid))
                digest = hashlib.sha256(body['bytes']).hexdigest()
                if selected:
                    require(selected['code_sha256'] == digest and selected['class_id'] == cls['id'],
                            'Selected caller changed')
                callers.append(dict(UID=uid, Class=owner, name=method['name'], descriptor=method['descriptor'],
                                    PC=op['pc'], opcode=184, constant=op['operand']['Constant'],
                                    Code_SHA256=digest, member=member, selected=selected is not None))
    selected_open = [{k: v for k, v in r.items() if k != 'selected'} for r in callers
                     if r['selected'] and r['member']['name'] == 'open']
    require(selected_open and selected_open == routing['selected_native_call_sites']
            and any(r['member']['name'] == 'close' for r in callers), 'Call site proof differs')
    return dict(verified=True, entries=entries, callers=callers, modules=names(platform), class_id=cid,
                class_sha256=native['origin']['sha256'], observed_method=entries[0]['method'],
                exact_caller_inferred=False, native_executed=False, full_game_ready=False)


def validate(proof):
    require(proof['verified'] and len(proof['entries']) == 2 and proof['observed_method'] == proof['entries'][0]['method']
            and len({row['method'] for row in proof['entries']}) == 2, 'Distinct methods required')
    for op, (entry, decl) in enumerate(zip(proof['entries'], DECLARATIONS, strict=True), 6):
        require((entry['name'], entry['descriptor']) == decl and entry['operation'] == op
                and entry['loader'] == 'vanilla-application' and entry['source_id'] == J.JAR
                and entry['class_id'] == proof['class_id'] and entry['class_sha256'] == proof['class_sha256']
                and entry['owner'] == J.OWNER and entry['access'] == 264 and type(entry['method']) is int
                and entry['method'] > 0 and bool(entry['diagnostic_row']) == (op == 6),
                'Invalid JNA open/close binding')
    require([(r['path'], r['original'].lower(), r['name']) for r in proof['modules']]
            == [('com/sun/jna/platform/win32/' + owner + '.class', name, name) for owner, name in MODULES],
            'System module names changed')


def project(previous, proof):
    validate(proof)
    header = 'option casemap:none\n'
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and all(p.read_text('utf8') in previous for p in [*J.KERNELS, M.IDS.KERNEL, M.KERNEL]),
            'Expected the current JNA implementation')
    imports = {'LoadLibraryExW': 'PROC', 'GetSystemDirectoryW': 'PROC'}
    table = list(records())
    extra = f'.const\nALIGN 8\nJSL_COUNT EQU {len(table)}\nPUBLIC jsl_names\njsl_names LABEL BYTE\n'
    for stem, length, *units in table:
        extra += f' DWORD {stem},{length}\n WORD ' + ','.join(map(str, units)) + '\n'
    extra += KERNEL.read_text('utf8') + '\n'
    for row in proof['entries']:
        uid = row['method']
        imports[f'boom_trace_method{uid}'] = 'BYTE'
        require(f'boom_m{uid} PROC' not in previous, 'Duplicate native adapter')
        extra += f'PUBLIC boom_m{uid},boom_m{uid}_native\n'
        extra += J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    require(all(f'EXTERN {name}:' not in previous for name in imports), 'Duplicate import')
    lines = ''.join(f'EXTERN {n}:{kind}\n' for n, kind in sorted(imports.items()))
    return header + lines + previous[len(header):-4] + extra + 'END\n'


def install(selection, proof, reference, retirement):
    validate(proof)
    row = proof['entries'][0]
    symbol = f"boom_m{row['method']}"
    require([(r['symbol'], r['row']) for r in retirement['retired']] == [(symbol, row['diagnostic_row'])],
            'Only the observed open diagnostic can be retired')
    pending = set(selection['unprovided_diagnostic_symbols'])
    natives = dict(selection['selected_runtime_provider_natives'])
    pending.remove(symbol)
    for item in proof['entries']:
        key = str(item['method'])
        require(key not in natives and key not in selection['selected_methods'] and 'boom_m' + key not in pending,
                'Duplicate binding')
        natives[key] = dict(item, family='jna_system_library', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=sorted(pending))


def project_entry(previous):
    """Drain only after the worker join and report independently of Java cleanup."""
    drain = 'vpe_native_owners_clear:\n'
    report = 'vpe_native_memory_report_done:\n'
    require(previous.count(drain) == previous.count(report) == 1 and previous.endswith('\nEND\n')
            and DRAIN not in previous and REPORT not in previous
            and previous.index(' call boom_provider_threads_close\n') < previous.index(drain)
            < previous.index('vpe_current_heap_teardown_ready:\n') < previous.index(report),
            'Unrecognized process owner shutdown sequence')
    code = previous.replace(drain, drain + f' call {DRAIN}\n test eax,eax\n jnz vpe_native_owner_error\n')
    write = f""" lea rcx,jsl_report_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je vpe_io_failed
 mov rbx,rax
 mov rcx,rax
 lea rdx,{REPORT}
 mov r8d,96
 lea r9,boom_vm_entry_written
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz vpe_close_failed
 cmp DWORD PTR [boom_vm_entry_written],96
 jne vpe_close_failed
 mov rcx,rbx
 call CloseHandle
 test eax,eax
 jz vpe_io_failed
"""
    code = code.replace(report, report + write)
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {DRAIN}:PROC\nEXTERN {REPORT}:BYTE\n' + code[:-4]
            + f'.const\njsl_report_name WORD {units},0\nEND\n')


def decode(data):
    require(len(data) == 96, 'Expected a complete library report')
    fields = ('magic abi size capacity attempts opened closed drained rejected load_errors close_errors '
              'live peak first_id first_flags last_id last_flags bad_flags last_error stopping busy '
              'drain_status length invalid_close').split()
    values = struct.unpack('<24I', data)
    require(values[:4] == (0x424c4e4a, 1, 96, 64), 'Different library report')
    r = dict(zip(fields, values, strict=True))
    require(r['opened'] == r['live'] + r['closed'] + r['drained']
            and r['live'] <= r['peak'] <= r['capacity'] and r['opened'] <= r['attempts'],
            'Library reference imbalance')
    for which in ('first', 'last'):
        index = r[which + '_id']
        require(0 <= index <= len(MODULES) or index == 0xffffffff, 'Unknown module ID')
        r[which + '_module'] = ('<process>' if index == 0xffffffff else
                               MODULES[index-1][1] if index else None)
    return r
