"""Propose and render a source-qualified batch of original static Lambdas.

The existing Class writer and static assembly backend remain authoritative.
This API allocates only at an explicit namespace tail supplied by the caller;
it does not mutate that namespace or assemble, link or execute game code.
Failure cells share one separately emitted assembly bank, with exact aliases.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CLOCK = load('static_batch_clock', ROOT / 'scripts/normal-lambda-system-clock.py')
C = load('static_batch_original_contract', ROOT / 'scripts/normal-lambda-source.py')
RECORD = load('static_batch_original_record', ROOT / 'scripts/normal-lambda-shared-cp-source.py')
ASM = load('static_batch_original_assembly', ROOT / 'scripts/normal-lambda-bulk-static-assembly.py')
require = C.require


def selected(member, selection):
    uid = member['method']
    expected = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                    code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
    body = selection['selected_function_sha256'].get('boom_m' + str(uid) + '_body')
    require(selection['selected_methods'].get(str(uid)) == expected and member['code_sha256'] and
            isinstance(body, str) and re.fullmatch('[0-9a-f]{64}', body),
            'Original constructor/implementation Code and assembly body must already be selected')
    return dict(original_member=copy.deepcopy(member), selected=expected, body_sha256=body)


def propose(sources, namespace, selection, requests, host_mirrors, class_path):
    """Return proposed records/blobs; only original REF6 reference rules apply."""
    require(requests and all(type(namespace[k]) is int and namespace[k] >= 0
                            for k in ('type_capacity', 'method_capacity', 'field_capacity')),
            'Nonempty requests and explicit integer namespace tail required')
    contracts = []
    for host, constant in requests:
        require(type(host) is int and 0 <= host < len(sources.classes) and type(constant) is int and constant > 0,
                'Original Class and CP coordinates required')
        contracts.append(C.site(sources, sources.classes[host], constant))
    contracts.sort(key=lambda row: (row['host']['class_id'], row['constant']))
    require(len({r['binding_label'] for r in contracts}) == len(contracts), 'Duplicate original site')
    hosts = {row['host']['class_id'] for row in contracts}
    with zipfile.ZipFile(C.S.checked(sources.summary['class_literals']['index'])) as archive:
        canonical_mirrors = {row['type_id']: row for line in archive.open('types.jsonl')
                             if (row := json.loads(line))['type_id'] in hosts}
    require(set(canonical_mirrors) == hosts and all(host_mirrors.get(cid) == canonical_mirrors[cid] for cid in hosts),
            'Host loader/module mirrors must equal the original locked Class metadata')
    existing = namespace.get('all_normal_additions', []) + namespace.get('all_slots', [])
    require(not {r['binding_label'] for r in contracts} &
            {g['contract']['binding_label'] for g in existing if 'contract' in g}, 'Existing factory collision')
    cid, uid, fid = (namespace[k] for k in ('type_capacity', 'method_capacity', 'field_capacity'))
    records, blobs, proofs = [], {}, []
    for contract in contracts:
        host = contract['host']['class_id']
        mirror = host_mirrors[host]
        require(mirror['type_id'] == host, 'Exact original host mirror required')
        record, blob = RECORD.record(sources, contract, type_id=cid, method_id=uid, field_id=fid,
                                     class_file=Path(class_path(cid, contract)), host_mirror=mirror)
        bootstrap = selection['selected_classes']
        bootstrap = [r for r in bootstrap if r['class_id'] == contract['bootstrap_member']['class_id']]
        require(len(bootstrap) == 1 and bootstrap[0]['diagnostic'] is None,
                'Original bootstrap Class must have normal initialization eligibility')
        member = contract['implementation_member']
        target = CLOCK.selected(member, selection, require) if CLOCK.domain(contract) else selected(member, selection)
        proofs.append(dict(type_id=cid, original_targets=[selected(record['object_constructor'], selection), target]))
        require(record['layout']['reference_prefix'] == len(contract['captures']) and
                len(record['methods']) == 3, 'Exact original static reference Class layout')
        records.append(record)
        blobs[cid] = blob
        cid += 1
        uid += 3
        fid += len(record['layout']['fields'])
    return dict(records=records, class_bytes=blobs, original_targets=proofs,
                proposed_capacities=dict(type_capacity=cid, method_capacity=uid, field_capacity=fid),
                namespace_mutated=False, original_Code_modified=False, full_game_ready=False)


def render(records, sources, failure_symbol):
    """Return Code and one root-bank module, preserving every backend procedure."""
    require(records and re.fullmatch(r'boom_[A-Za-z0-9_]+', failure_symbol), 'Explicit assembly root-bank symbol')
    require(len({g['type_id'] for g in records}) == len(records), 'Unique proposed Class identities')
    parts, inverses, proofs = [], [], []
    for index, record in enumerate(records):
        require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')
        text, proof = ASM.body(record, sources)
        ident = record['type_id']
        declaration = f'PUBLIC boom_lambda_failure_root{ident}\nboom_lambda_failure_root{ident} QWORD ?\n'
        require(text.count(declaration) == 1, 'One original failure-cell declaration')
        after = text.replace(declaration, '', 1)
        require(after.replace('.data?\nALIGN 8\n.data\n', '.data?\nALIGN 8\n' + declaration + '.data\n', 1) == text,
                'Complete static-backend Source inverse for failure storage')
        parts.append(after)
        inverses.append(dict(type_id=ident, original_declaration=declaration,
                             original_Source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                             emitted_Source_sha256=hashlib.sha256(after.encode()).hexdigest()))
        proofs.append(proof)
    code = '\n'.join(parts)
    definitions = set(re.findall(r'(?m)^(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|BYTE|WORD)\b)', code))
    references = set(re.findall(r'\bboom_\w+\b', code))
    procedures = set(re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b', code))
    imports = references - definitions
    header = 'option casemap:none\n' + ''.join('EXTERN ' + name + ':' +
                ('PROC' if name in procedures else 'BYTE') + '\n' for name in sorted(imports))
    bank = 'option casemap:none\n.data?\nALIGN 8\nPUBLIC ' + failure_symbol + '\n'
    bank += failure_symbol + ' QWORD ' + str(len(records)) + ' DUP(?)\n'
    for index, record in enumerate(records):
        alias = 'boom_lambda_failure_root' + str(record['type_id'])
        require(alias in imports and alias not in definitions, 'Code consumes separately owned canonical failure cell')
        bank += f'PUBLIC {alias}\n{alias} EQU {failure_symbol}+{8 * index}\n'
    return dict(code=header + code + '\nEND\n', failure_storage=bank + 'END\n',
                backend_proofs=proofs, failure_storage_inverses=inverses,
                failure_root_span=dict(symbol=failure_symbol, count=len(records), type_ids=[g['type_id'] for g in records]),
                new_persistent_root_spans=1, new_persistent_root_cells=len(records),
                all_backend_procedures_unchanged=True, assembled=False, executed=False)
