"""Bind the original WindowsNativeDispatcher.GetVolumePathName0 to its Win64 service."""
from pathlib import Path
import copy
import hashlib
import importlib.util


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location('wvp_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


W = load('windows-create-directory-source')
A, R, I, Z, N, require = W.A, W.R, W.I, W.Z, W.N, W.require
OWNER = W.OWNER
NAME, DESC = 'GetVolumePathName0', '(J)Ljava/lang/String;'
SERVICE = 'boom_windows_nio_volume_path'
POOL = W.POOL
KERNEL = ROOT/'native/providers/windows_nio_volume_path.asm.inc'


def call_site(raw, method):
    code = raw.code(method)
    require(method['access'] == 8 and method['name'] == 'GetVolumePathName'
            and method['descriptor'] == '(Ljava/lang/String;)Ljava/lang/String;' and code, 'Original static wrapper required')
    ops = list(I.stream(code['bytes']))
    sites = []
    for i, op in enumerate(ops):
        if op['opcode'] != 184:
            continue
        cp = op['operand']['Constant']
        member = raw.member(cp)
        if (member['owner'], member['name'], member['descriptor']) != (OWNER, NAME, DESC):
            continue
        require(not member['interface'] and i and ops[i-1]['opcode'] == 182,
                'Expected the native call immediately after the path address')
        address = ops[i-1]
        require(raw.member(address['operand']['Constant']) ==
                dict(owner='sun/nio/fs/NativeBuffer', name='address', descriptor='()J', interface=False),
                'The argument must be the original NativeBuffer address')
        sites.append(dict(PC=op['pc'], CP=cp, opcode=184, target=member, address_PC=address['pc']))
    require(len(sites) == 1, 'Expected a unique original volume path call')
    return sites[0], hashlib.sha256(code['bytes']).hexdigest()


def qualify(summary, cls, selection, trace, diagnostics, observation, reference):
    origin = cls['origin']
    require(cls['name'] == OWNER and origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
            and origin['java_class_major'] == 65 and not origin.get('generated'), 'Windows Java 21 bootstrap owner required')
    ref = A.artifact(reference)
    require(ref['digest']['sha256'] == N.PINNED['WindowsNativeDispatcher.c'], 'Wrong native source revision')
    blob, backing = A.original_class(summary, cls)
    raw = I.Source(blob)
    require(raw.name == OWNER and hashlib.sha256(blob).hexdigest() == origin['sha256']
            and len(raw.methods) == len(cls['method_ids']), 'Complete original class and method IDs required')
    methods = list(zip(cls['method_ids'], raw.methods, strict=True))

    def find(name, descriptor):
        entries = [(uid, m) for uid, m in methods if (m['name'], m['descriptor']) == (name, descriptor)]
        require(len(entries) == 1, 'Unique original declaration required')
        return entries[0]

    uid, method = find(NAME, DESC)
    cid = cls['id']
    require(method['access'] == 266 and raw.code(method) is None and str(uid) not in selection['selected_methods']
            and str(uid) not in selection['selected_runtime_provider_natives'], 'Unprovided private static native required')
    caller, wrapper = find('GetVolumePathName', '(Ljava/lang/String;)Ljava/lang/String;')
    site, digest = call_site(raw, wrapper)
    fact = dict(class_id=cid, name=wrapper['name'], descriptor=wrapper['descriptor'],
                code_sha256=digest, source_sha256=origin['sha256'])
    require(selection['selected_methods'].get(str(caller)) == fact, 'Selected original Java wrapper required')
    symbol = 'boom_m'+str(uid)
    matches = [m for m in Z.STUB.finditer(diagnostics) if m[1] == symbol]
    require(len(matches) == 1 and symbol in selection['unprovided_diagnostic_symbols'],
            'Unique unprovided native symbol required')
    row = int(matches[0][2])
    words = [row, 2, cid, uid, site['CP'], site['opcode']]
    require(diagnostics.count(f'boom_diagnostic_row{row} DWORD '+','.join(map(str, words))+'\n') == 1
            and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n DWORD 0,{cid}\n QWORD 0\n') == 1,
            'Complete original native trace row and diagnostic identity required')
    require(observation['verified'] and observation['diagnostic']['DWORDs'] == words
            and observation['diagnostic']['canonical_stop'] == matches[0][0]
            and observation['original_Context']['UID'] == caller and observation['original_Context']['PC'] == site['address_PC']
            and observation['target']['UID'] == uid and observation['target']['origin'] == origin
            and observation['target']['name'] == NAME and observation['target']['descriptor'] == DESC
            and observation['target']['ClassID'] == cid and observation['target']['Code_length'] is None,
            'The observed caller context and native row must resolve independently')
    native = dict(method=uid, class_id=cid, owner=OWNER, name=NAME, descriptor=DESC, loader='bootstrap',
                  class_sha256=origin['sha256'], access=266, source_id='jdk:java.base', operation=0, diagnostic_row=row)
    return dict(verified=True, rule='WindowsNativeDispatcher.GetVolumePathName0', native=native,
                caller=dict(method=caller, **fact), site=site, buffer_units=261,
                new_registered_root_cells=0, new_original_Java_Code=0, new_namespace_IDs=0,
                inputs=[*backing, ref, A.artifact(KERNEL), *[A.artifact(p) for p in
                        (__file__, W.__file__, N.__file__, W.C.__file__, I.__file__, R.__file__, Z.__file__)]],
                Source_only=True, full_game_ready=False)


def validate(proof):
    n = proof['native']
    require(proof['verified'] and proof['rule'] == 'WindowsNativeDispatcher.GetVolumePathName0'
            and proof['buffer_units'] == 261 and (n['owner'], n['name'], n['descriptor'], n['access'],
            n['operation']) == (OWNER, NAME, DESC, 266, 0) and A.artifact(KERNEL) in proof['inputs'],
            'The current verified native and assembly source are required')
    return n


def project(previous, proof, directory):
    n = validate(proof)
    uid, cid = n['method'], n['class_id']
    file, _ = W.C.SPECS['attributes']
    legacy = (ROOT/'native/providers'/file).read_text('utf8')
    selected, _ = W.C.project(legacy, 'attributes')
    original = W.project('option casemap:none\n'+selected+'\nEND\n', directory)
    prior = directory['native']
    require(previous == original and prior['class_id'] == cid and prior['class_sha256'] == n['class_sha256']
            and prior['method'] != uid, 'Expected the installed NIO service for the same dispatcher')
    header = f'EXTERN boom_trace_method{uid}:BYTE\n'
    body = KERNEL.read_text('utf8')+'\n'
    exports = f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n'
    entry = R.native_adapter(uid, cid, POOL, SERVICE, n['operation'])
    extra = header+body+exports+entry
    result = previous[:-4]+extra+'END\n'
    require(result.replace(extra, '', 1) == previous and result.count(extra) == 1,
            'Existing pool, procedures and cleanup must be preserved byte for byte')
    return result


def install(selection, diagnostics, proof, source_ref):
    n = validate(proof)
    name = 'boom_m'+str(n['method'])
    updated = copy.deepcopy(selection)
    table = updated['selected_runtime_provider_natives']
    require(str(n['method']) not in table
            and name in selection['unprovided_diagnostic_symbols'], 'Only an unresolved native may be installed')
    after, retirement = Z.retire(diagnostics, [name], factories=set(), allowed_missing=set())
    require(Z.restore(after, retirement) == diagnostics and len(retirement['retired']) == 1
            and retirement['retired'][0]['row'] == n['diagnostic_row'], 'Exactly one matching stop must be retired')
    table[str(n['method'])] = dict(n, family='Windows_NIO_volume_path', qualified_Source=source_ref)
    updated['unprovided_diagnostic_symbols'] = sorted(set(selection['unprovided_diagnostic_symbols'])-{name})
    delta = A.source_difference(selection, updated)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == 1,
            'Unexpected source selection change')
    return updated, after, retirement, delta
