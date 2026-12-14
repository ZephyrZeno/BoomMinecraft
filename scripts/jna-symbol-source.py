"""Bind JNA's original SymbolProvider implementation and Win64 module owner."""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('jna_libraries', Path(__file__).with_name('jna-system-library-source.py'))
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
J, require = L.J, L.require
KERNEL = J.PROVIDERS / 'jna_symbol.asm.inc'
SERVICE = 'boom_jna_symbol_service'
REPORT = 'boom_jna_symbol_report'
REPORT_FILE = 'boom-jna-symbol.bin'
APIS = ('GetModuleHandleW', 'GetProcAddress', 'SleepConditionVariableSRW', 'WakeAllConditionVariable')
SIGNATURE = '(JLjava/lang/String;)J'
CALLER = 'com/sun/jna/NativeLibrary$1'
CALLER_SIG = '(JLjava/lang/String;Lcom/sun/jna/SymbolProvider;)J'


def qualify(summary, sources, selection, trace, library, dispatch, prior, frontier):
    L.validate(prior)
    require(library['digest']['sha256'] == J.JAR_SHA
            and hashlib.sha256(dispatch).hexdigest() == J.SOURCES['dispatch.c'], 'Different JNA version')
    states = {r['class_id']: r for r in selection['selected_classes']}

    def original(owner):
        cls = sources.lookup('vanilla-application', owner)
        require(cls and cls['origin']['source_id'] == J.JAR and cls['name'] == owner
                and cls['origin']['loader'] == 'vanilla-application', 'Expected the platform library')
        blob, refs = J.A.original_class(summary, cls)
        require(refs == [library] and cls['origin']['sha256'] == hashlib.sha256(blob).hexdigest()
                == states[cls['id']]['source_sha256'], 'Original class identity changed')
        return cls, J.I.Source(blob)

    native, raw = original(J.OWNER)
    uid, method = L.M._unique(native, raw, 'findSymbol', SIGNATURE)
    cid = native['id']
    require(native['origin']['sha256'] == prior['class_sha256'] and cid == prior['class_id']
            and method['access'] == 264 and raw.code(method) is None
            and str(uid) not in selection['selected_runtime_provider_natives']
            and str(uid) not in selection['selected_methods'], 'Expected unbound static native declaration')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong symbol lookup trace')
    host, reader = original(CALLER)
    caller, code_method = L.M._unique(host, reader, 'getSymbolAddress', CALLER_SIG)
    code = reader.code(code_method)['bytes']
    selected = selection['selected_methods'][str(caller)]
    require(selected['code_sha256'] == hashlib.sha256(code).hexdigest()
            and selected['class_id'] == host['id'], 'Wrong selected symbol provider')
    member = dict(owner=J.OWNER, name='findSymbol', descriptor=SIGNATURE, interface=False)
    invokes = [op for op in J.I.stream(code)
               if op['opcode'] == 184 and reader.member(op['operand']['Constant']) == member]
    require(len(invokes) == 1, 'Expected a unique static symbol call')
    cp = invokes[0]['operand']['Constant']
    symbol = 'boom_m' + str(uid)
    require(frontier['symbol'] == symbol and frontier['class_id'] == cid and frontier['kind'] == 'method'
            and frontier['source_sha256'] == native['origin']['sha256']
            and frontier['binding'] == dict(label=symbol, kind='native_declaration', caller_class=host['id'],
                caller_method=caller, constant=cp, opcode=184, resolved_method=uid, descriptor=SIGNATURE,
                implemented=False) and symbol in selection['unprovided_diagnostic_symbols'],
            'Unresolved native edge does not match the original invocation')
    entry = dict(method=uid, class_id=cid, owner=J.OWNER, name='findSymbol', descriptor=SIGNATURE, access=264,
                 class_sha256=native['origin']['sha256'], loader='vanilla-application',
                 source_id=J.JAR, operation=8, diagnostic_row=None)
    site = dict(UID=caller, Class=CALLER, name='getSymbolAddress', descriptor=CALLER_SIG, PC=invokes[0]['pc'],
                opcode=184, constant=cp, Code_SHA256=selected['code_sha256'], member=member)
    return dict(verified=True, entries=[entry], callers=[site], class_id=cid, class_sha256=entry['class_sha256'],
                original_declaration=True, native_executed=False, full_game_ready=False)


def validate(proof):
    require(proof['verified'] and proof['original_declaration']
            and len(proof['entries']) == len(proof['callers']) == 1, 'One original binding required')
    item, site = proof['entries'][0], proof['callers'][0]
    require(type(item['method']) is int and item['method'] > 0 and item['operation'] == 8
            and item['class_id'] == proof['class_id'] and item['class_sha256'] == proof['class_sha256']
            and item['owner'] == J.OWNER and item['access'] == 264 and item['loader'] == 'vanilla-application'
            and item['source_id'] == J.JAR and item['name'] == 'findSymbol' and item['descriptor'] == SIGNATURE
            and item['diagnostic_row'] is None, 'Invalid native symbol lookup')
    require(site['UID'] != item['method'] and site['Class'] == CALLER and site['descriptor'] == CALLER_SIG
            and site['name'] == 'getSymbolAddress' and site['opcode'] == 184 and site['PC'] >= 0
            and site['constant'] > 0 and site['member'] == dict(owner=J.OWNER, name='findSymbol',
                descriptor=SIGNATURE, interface=False), 'Invalid symbol provider')
    return item


def install(selection, proof, reference):
    row = validate(proof)
    key = str(row['method'])
    symbol = 'boom_m' + key
    natives = dict(selection['selected_runtime_provider_natives'])
    pending = list(selection['unprovided_diagnostic_symbols'])
    require(key not in natives and key not in selection['selected_methods'] and pending.count(symbol) == 1,
            'Duplicate or unexpected symbol lookup')
    pending.remove(symbol)
    natives[key] = dict(row, family='jna_symbol', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, proof):
    row = validate(proof)
    header = 'option casemap:none\n'
    uid = row['method']
    require(previous.startswith(header) and previous.endswith('\nEND\n') and SERVICE not in previous
            and previous.count(L.KERNEL.read_text('utf8')) == 1 and f'boom_m{uid} PROC' not in previous,
            'Expected unmodified system library owner')
    old = 'jsl_release:\n mov QWORD PTR [rsi],-1\n inc jsl_busy\n'
    require(previous.count(old) == 1, 'Unexpected close reservation')
    wait = """ mov rcx,rsi
 call jsym_wait
 test eax,eax
 jnz jsl_release_idle
 mov [rsi],r12
 dec jsl_busy
 jmp jsl_busy_exit
jsl_release_idle:
"""
    imports = {name: 'PROC' for name in APIS}
    imports[f'boom_trace_method{uid}'] = 'BYTE'
    require(all(f'EXTERN {name}:' not in previous for name in imports), 'Duplicate symbol import')
    lines = ''.join(f'EXTERN {n}:{kind}\n' for n, kind in sorted(imports.items()))
    body = previous.replace(old, old + wait)
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (header + lines + body[len(header):-4] + KERNEL.read_text('utf8')
            + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n' + leaf + 'END\n')


def project_entry(previous):
    start = ' lea rcx,jsl_report_name\n'
    end = ' call boom_main_jimage_write_report\n'
    require(previous.count(start) == previous.count(end) == 1 and previous.index(start) < previous.index(end)
            and previous.endswith('\nEND\n') and REPORT not in previous, 'Unexpected report owner')
    template = previous[previous.index(start):previous.index(end)]
    require(template.count(' call WriteFile\n') == 1 and template.count(',96\n') == 2
            and template.count(' lea rdx,' + L.REPORT + '\n') == 1, 'Unknown library report ABI')
    write = template.replace('jsl_report_name', 'jsym_report_name').replace(L.REPORT, REPORT).replace(',96\n', ',64\n')
    units = ','.join(str(ord(ch)) for ch in REPORT_FILE)
    return (f'EXTERN {REPORT}:BYTE\n' + previous[:-4].replace(end, write + end)
            + f'.const\njsym_report_name WORD {units},0\nEND\n')


def decode(data):
    require(len(data) == 64, 'Expected symbol report')
    fields = ('magic abi size capacity requests hits misses active peak rejected last_error waits wait_errors '
              'empty last_length reserved').split()
    values = struct.unpack('<16I', data)
    require(values[:4] == (0x4d59534a, 1, 64, 64) and values[-1] == 0, 'Unknown symbol report')
    r = dict(zip(fields, values, strict=True))
    require(r['requests'] == r['hits'] + r['misses'] + r['active']
            and r['active'] <= r['peak'] <= r['requests'] and r['empty'] <= r['misses']
            and r['last_length'] <= 1023 and r['wait_errors'] <= r['waits'], 'Inconsistent symbol counters')
    return r
