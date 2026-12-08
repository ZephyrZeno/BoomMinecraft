"""Join independently rechecked original replay sites into unqualified RLCM rows.

Shared CP labels retain every original caller/PC. This is build-time glue; it
does not grant a closed-loader-profile proof or emit a qualified runtime pool.
"""
import copy
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = module('resolution_replay_base', 'class-resolution-missing-source.py')
REPLAY = module('resolution_replay_reader', 'original-method-replay-source.py')


def project(qualified, classes):
    need = BASE.require
    need(qualified.get('verified') is True and qualified.get('Source_only') is True
         and qualified.get('nominal_ids_unchanged') is True
         and qualified.get('complete_classpath_negative_proven') is False
         and qualified.get('unresolved_bridges_implemented') is False
         and qualified.get('method_machine_admitted') is False
         and qualified.get('actual_graph_installed') is False
         and qualified.get('full_game_ready') is False,
         'Independently rechecked, unadmitted original replay required')
    owners = {row['id']: row for row in classes}
    need(len(owners) == len(classes), 'Unique original Class owners required')
    methods = {row['UID']: row for row in qualified['original_methods']}
    need(len(methods) == len(qualified['original_methods']), 'Unique original replay methods required')
    calls = qualified['missing_class_call_sites']
    need(calls, 'At least one actual emitted original missing-Class call required')
    labels, sites, keys = {}, set(), set()
    for call in calls:
        uid, cid, pc = call['UID'], call['Class'], call['PC']
        need(uid in methods and cid in owners and methods[uid]['Class'] == cid
             and call['negative_proof_qualified'] is False, 'Original replay call ownership differs')
        method, owner, binding = methods[uid], owners[cid], call['binding']
        need(method['Class_SHA256'] == owner['origin']['sha256'] and uid in owner['method_ids'],
             'Original replay owner identity differs')
        need(binding['kind'] == 'missing_class_resolution' and binding['implemented'] is False
             and binding['caller_class'] == cid and binding['caller_method'] == uid
             and binding['label'] == call['label'], 'Actual missing-Class binding required')
        instructions = {ins['pc']: ins for ins in REPLAY.RAW.stream(bytes.fromhex(method['Code_hex']))}
        need(pc in instructions and instructions[pc]['opcode'] == binding['opcode']
             and REPLAY.constant_index(instructions[pc]) == binding['constant']
             and pc in method['emitted_PCs'], 'Original emitted missing-Class instruction required')
        name, loader = binding['protocol'], owner['origin']['loader']
        need(loader in BASE.LOADER_KEYS and isinstance(name, str) and name
             and not any(c in name for c in '.;[\0') and not name.startswith('/')
             and not name.endswith('/') and '//' not in name, 'Fixed builtin loader and scalar internal name required')
        key = BASE.LOADER_KEYS[loader], name
        fact = dict(class_id=cid, constant=binding['constant'], opcode=binding['opcode'],
                    descriptor=binding['descriptor'], initiating_loader_key=key[0], internal_name=name)
        label = call['label']
        need(label not in labels or labels[label]['target'] == fact,
             'Shared missing-Class label has contradictory source facts')
        if label not in labels: labels[label] = dict(target=fact, original_sites=[])
        site_key = uid, pc, label
        need(site_key not in sites, 'Duplicate original missing-Class call site')
        sites.add(site_key)
        labels[label]['original_sites'].append(dict(UID=uid, PC=pc, Class_SHA256=method['Class_SHA256'],
                                                   Code_SHA256=method['Code_SHA256']))
        keys.add(key)
    rows, units = [], []
    for loader, name in sorted(keys):
        internal = name.encode('utf-16-le', errors='surrogatepass')
        binary = name.replace('/', '.').encode('utf-16-le', errors='surrogatepass')
        a = [int.from_bytes(internal[i:i+2], 'little') for i in range(0, len(internal), 2)]
        b = [int.from_bytes(binary[i:i+2], 'little') for i in range(0, len(binary), 2)]
        need(0 < len(a) == len(b) <= 65535, 'RLCM name length differs')
        at = len(units); units.extend(a); bt = len(units); units.extend(b)
        rows.append(dict(internal_name=name, binary_name=name.replace('/', '.'),
                         internal_offset=at, internal_length=len(a), binary_offset=bt, binary_length=len(b),
                         initiating_loader_key=loader, negative_proof_qualified=0, source_epoch=0,
                         negative_proof_SHA256=None, reserved=0))
    by_key = {(r['initiating_loader_key'], r['internal_name']): i for i, r in enumerate(rows)}
    lines = ['option casemap:none', 'EXTERN ' + BASE.SERVICE + ':PROC', 'EXTERN ' + BASE.POOL + ':BYTE', '.code']
    shims = []
    for label, value in sorted(labels.items()):
        target = value['target']; index = by_key[target['initiating_loader_key'], target['internal_name']]
        lines += ['PUBLIC ' + label, label + ' PROC', ' lea rdx,' + BASE.POOL,
                  ' mov r8d,' + str(index), ' mov r9d,' + str(target['initiating_loader_key']),
                  ' jmp ' + BASE.SERVICE, label + ' ENDP']
        shims.append(dict(label=label, row=index, target=target,
                          original_sites=sorted(copy.deepcopy(value['original_sites']), key=lambda r: (r['UID'], r['PC'])),
                          preserves_caller_Context=True, tail_jump=True))
    lines.append('END')
    plan = dict(schema='original_replay_missing_Class_bindings_v1', verified=True, Source_only=True,
                service=BASE.SERVICE, pool_symbol=BASE.POOL, rows48=rows, UTF16_units=units, shims=shims,
                actual_original_call_sites=len(sites), shared_labels_preserve_all_sites=True,
                closed_source_profile_qualified=0, pool_source_epoch=0, pool_data_ASM_generated=False,
                production_profile_bound=False, negative_proof_qualified=False, actual_graph_installed=False,
                full_game_ready=False)
    return plan, '\n'.join(lines) + '\n'
