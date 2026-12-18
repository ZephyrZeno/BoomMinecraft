"""Bind Java 21's management library to the Win64 assembly VM."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/management.asm.inc'
JIMAGE = ROOT / 'native/providers/native_library_jimage.asm.inc'
VM = 'sun/management/VMManagementImpl'
FACTORY = 'java/lang/management/ManagementFactory'
PROVIDER = 'com/sun/management/internal/PlatformMBeanProviderImpl'
LOADER = 'jdk/internal/loader/NativeLibraries'
SERVICE = 'boom_native_library_with_management_service'
POOL = 'boom_management_interface'
ENTRIES = (
    ('getVersion0', '()Ljava/lang/String;', 0x10a),
    ('initOptionalSupportFields', '()V', 0x10a),
    ('getProcessId', '()I', 0x102),
    ('getVmArguments0', '()[Ljava/lang/String;', 0x101),
    ('getStartupTime', '()J', 0x101),
    ('getUptime0', '()J', 0x102),
    ('getAvailableProcessors', '()I', 0x101),
)
OPTIONAL = ('compTimeMonitoringSupport', 'threadContentionMonitoringSupport',
            'currentThreadCpuTimeSupport', 'otherThreadCpuTimeSupport',
            'objectMonitorUsageSupport', 'synchronizerUsageSupport',
            'threadAllocatedMemorySupport', 'remoteDiagnosticCommandsSupport')


def load(name):
    spec = importlib.util.spec_from_file_location('management_' + name, Path(__file__).with_name(name + '.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


A = load('original-source-delta')
I = load('verify-translation-ir')
J = load('native-library-jimage-source')
R = load('verify-batch-frames')
Z = load('original-diagnostic-retirement-source')
require = A.require


def replace(text, old, new, expected=1):
    require(text.count(old) == expected, 'Unexpected management source inventory for ' + old)
    return text.replace(old, new)


def module_literal(index, library=b'management'):
    with zipfile.ZipFile(index) as archive:
        ids = [row['id'] for line in archive.open('canonical.jsonl')
               if (row := json.loads(line))['utf16'] == list(library)]
    require(len(ids) == 1 and type(ids[0]) is int and 0 <= ids[0] < 2**32,
            'Expected one original canonical management string')
    return ids[0]


def original(cls, blob, name):
    origin = cls['origin']
    module = {LOADER: 'java.base', PROVIDER: 'jdk.management'}.get(name, 'java.management')
    raw = I.Source(blob)
    require(raw.name == cls['name'] == name and origin['loader'] == 'bootstrap'
            and origin['source_id'] == 'jdk:' + module and origin['java_class_major'] == 65
            and not origin.get('generated') and hashlib.sha256(blob).hexdigest() == origin['sha256']
            and len(raw.methods) == len(cls['method_ids']) == len(set(cls['method_ids'])),
            'Expected original Java 21 bootstrap class ' + name)
    return raw


def load_site(cls, raw, selected, *, library=b'management', prefix='lambda$loadNativeLib$'):
    sites = []
    for uid, method in zip(cls['method_ids'], raw.methods, strict=True):
        if not method['name'].startswith(prefix):
            continue
        code = raw.code(method)
        ops = list(I.stream(code['bytes']))
        require([op['opcode'] for op in ops] in ([18, 184, 1, 176], [19, 184, 1, 176]),
                'Changed management load sequence')
        const, call = (op['operand']['Constant'] for op in ops[:2])
        require(raw.symbol(const) == dict(StringUtf16=list(library))
                and raw.member(call) == dict(owner='java/lang/System', name='loadLibrary',
                                             descriptor='(Ljava/lang/String;)V', interface=False),
                'Expected original System.loadLibrary invocation')
        digest = hashlib.sha256(code['bytes']).hexdigest()
        require(selected.get(str(uid)) == dict(class_id=cls['id'], name=method['name'],
                descriptor=method['descriptor'], source_sha256=cls['origin']['sha256'], code_sha256=digest),
                'Library loader must be selected from the same source')
        sites.append(dict(caller=uid, PC=ops[1]['pc'], name_CP=const, call_CP=call, code_sha256=digest))
    require(len(sites) == 1, 'Expected one management library request')
    return sites[0]


def field_slots(cls, raw, state):
    require(state['class_id'] == cls['id'] and state['source_sha256'] == cls['origin']['sha256']
            and state['name'] == VM, 'Wrong VM management owner')
    slots = []
    for name in OPTIONAL:
        indices = [i for i, f in enumerate(raw.fields) if f['name'] == name]
        require(len(indices) == 1, 'Expected one support field ' + name)
        i = indices[0]
        field = raw.fields[i]
        rows = [v for v in state['fields'] if v['index'] == i]
        require(len(rows) == 1 and rows[0]['name'] == name and not rows[0]['reference']
                and rows[0]['declared_storage_bytes'] == 1 and rows[0]['descriptor'] == field['descriptor'] == 'Z'
                and rows[0]['access'] == field['access'] == 10, 'Support flag storage changed')
        slots.append(dict(name=name, index=i, symbol=f"boom_s{cls['id']}_{i}"))
    return slots


def qualify(originals, selection, trace, diagnostics, index):
    raw = {name: original(*originals[name], name) for name in (VM, FACTORY, LOADER)}
    cls = originals[VM][0]
    cid, origin = cls['id'], cls['origin']
    host, = [v for v in selection['selected_classes'] if v['class_id'] == cid]
    site = load_site(originals[FACTORY][0], raw[FACTORY], selection['selected_methods'])
    slots = field_slots(cls, raw[VM], host)
    loader = originals[LOADER][0]
    providers = selection['selected_runtime_provider_natives']
    routes = {}
    for uid, method in zip(loader['method_ids'], raw[LOADER].methods, strict=True):
        if method['name'] not in ('findBuiltinLib', 'load', 'unload') or not method['access'] & 256:
            continue
        row = providers[str(uid)]
        require(row['class_sha256'] == loader['origin']['sha256'] and row['class_id'] == loader['id']
                and row['owner'] == LOADER and row['name'] == method['name']
                and row['descriptor'] == method['descriptor'] and row['access'] == method['access']
                and method['name'] not in routes, 'Changed NativeLibraries adapter')
        routes[method['name']] = uid
    require(set(routes) == {'findBuiltinLib', 'load', 'unload'}, 'Incomplete native library lifecycle')
    methods = []
    stubs = {m[1]: int(m[2]) for m in Z.STUB.finditer(diagnostics)}
    for op, (name, descriptor, access) in enumerate(ENTRIES):
        uid, method = next_method(cls, raw[VM], name, descriptor)
        symbol = 'boom_m' + str(uid)
        require(method['access'] == access and raw[VM].code(method) is None
                and str(uid) not in selection['selected_methods'] and str(uid) not in providers
                and symbol in selection['unprovided_diagnostic_symbols'] and symbol in stubs,
                'Expected an unresolved original native ' + name)
        row = stubs[symbol]
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Wrong native frame or diagnostic')
        methods.append(dict(method=uid, class_id=cid, owner=VM, name=name, descriptor=descriptor,
                            access=access, loader='bootstrap', source_id=origin['source_id'],
                            class_sha256=origin['sha256'], operation=op, diagnostic_row=row))
    return dict(verified=True, methods=methods, slots=slots, load_site=site, routes=routes,
                literal=module_literal(index), kernel=A.artifact(KERNEL), jimage=A.artifact(JIMAGE),
                lifecycle=A.artifact(J.ORIGINAL_KERNEL), runtime_language='assembly',
                jni_function_table=False, vm_options=[], full_game_ready=False)


def next_method(cls, raw, name, descriptor):
    matches = [(uid, m) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)
               if (m['name'], m['descriptor']) == (name, descriptor)]
    require(len(matches) == 1, 'Expected one declaration for ' + name)
    return matches[0]


def install(selection, diagnostics, proof, source_ref):
    names = ['boom_m' + str(m['method']) for m in proof['methods']]
    result, retirement = Z.retire(diagnostics, names, factories=set(), allowed_missing=set())
    require(Z.restore(result, retirement) == diagnostics
            and {r['symbol']: r['row'] for r in retirement['retired']} ==
                {'boom_m' + str(m['method']): m['diagnostic_row'] for m in proof['methods']},
            'Retired a different native diagnostic')
    updated = copy.deepcopy(selection)
    for m in proof['methods']:
        updated['selected_runtime_provider_natives'][str(m['method'])] = dict(
            m, family='VM_management', qualified_Source=source_ref)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols']) - set(names))
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == len(ENTRIES),
            'Management must not change the Java method or class inventory')
    return updated, result, retirement, delta
