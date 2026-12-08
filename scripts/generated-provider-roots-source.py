"""Derive original Java dependency roots from a generated-Class emission.

The caller supplies one locked original Class inventory and original bytes.
This build-time operation checks the reported missing dispatch targets against
their original declarations and Code. It neither selects the transitive closure
nor certifies loader/module access, provider availability or runtime admission.
"""
import hashlib
import importlib.util
import json
from pathlib import Path


def _module(name):
    path = Path(__file__).resolve().with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('generated_roots_' + name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


_IR = _module('verify-translation-ir')
_FILES = _module('original-source-delta')


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _read_proof(ref):
    return json.loads(_FILES.checked(ref).read_bytes())


def discover(emission, classes, read_class, *, read_proof=_read_proof):
    """Return exact original Java roots, without a hand-maintained UID list.

    read_class(row) returns bytes from the caller's immutable source epoch.
    read_proof defaults to digest-checked artifacts; alternate implementations
    must enforce the same immutable-input contract. An empty dependency set is
    valid. Native/abstract targets need a different provider admission route.
    """
    _need(emission.get('schema') == 1 and emission.get('assembly_emitted') is True
          and emission.get('bytecode_type_verified') is True
          and emission.get('native_providers_linked') is False
          and emission.get('runtime_admission_complete') is False,
          'Expected a build-only, type-verified generated-Class emission')
    pending = emission.get('pending_provider_methods')
    _need(isinstance(pending, list)
          and all(type(uid) is int and 0 <= uid < 2**32 for uid in pending)
          and pending == sorted(set(pending)), 'Exact sorted unique pending method identities required')
    _need([row['id'] for row in classes] == list(range(len(classes))),
          'Complete ordered original Class inventory required')
    owners = {}
    for row in classes:
        for slot, uid in enumerate(row['method_ids']):
            _need(type(uid) is int and uid not in owners, 'Unique original method ownership required')
            owners[uid] = row, slot

    facts = {}
    for binding in emission['bindings']:
        if binding['kind'] != 'NormalVirtual':
            continue
        proof = read_proof(binding['source_proof'])
        _need(proof['declaration_uid'] == binding['declaration_uid']
              and proof['symbolic_owner'] == binding['holder']
              and proof['label'] == binding['label']
              and proof['source_opcode'] in (182, 185)
              and proof['complete_ordinary_virtual_dispatch'] is True
              and proof['abstract_declaration_called_directly'] is False,
              'Complete ordinary dispatcher binding differs')
        missing = proof.get('missing_target_methods', [])
        _need(isinstance(missing, list)
              and all(type(uid) is int for uid in missing)
              and len(set(missing)) == len(missing)
              and proof['all_concrete_target_entry_and_body_sources_provided'] is (not missing),
              'Missing dispatcher bodies must remain explicitly unprovided')
        declarations = proof['projection']['target_declarations']
        declared = {row['method']: row for row in declarations}
        targets = {row['target'] for row in proof['projection']['rows'] if row['target'] is not None}
        _need(len(declared) == len(declarations) and set(missing) <= targets & set(declared),
              'Missing method is not a declared target of the source dispatcher')
        for uid in missing:
            _need(uid not in facts or facts[uid] == declared[uid],
                  'Repeated dispatcher target has conflicting original provenance')
            facts[uid] = declared[uid]
    _need(set(facts) == set(pending), 'Emission dependencies differ from complete dispatcher proofs')

    cache, roots = {}, []
    for uid in pending:
        _need(uid in owners, 'Pending method is outside the original Class inventory')
        row, slot = owners[uid]
        fact = facts[uid]
        _need(fact['class_id'] == row['id'] and fact['Class_SHA256'] == row['origin']['sha256'],
              'Original pending-method Class identity differs')
        if row['id'] not in cache:
            blob = read_class(row)
            _need(isinstance(blob, bytes) and hashlib.sha256(blob).hexdigest() == row['origin']['sha256'],
                  'Original pending-method Class bytes differ')
            raw = _IR.Source(blob)
            _need((raw.name, raw.access, raw.parent, raw.interfaces) ==
                  (row['name'], row['access'], row['superclass'], row['interfaces'])
                  and len(raw.methods) == len(row['method_ids']),
                  'Original pending-method Class declarations differ')
            cache[row['id']] = raw
        raw = cache[row['id']]
        method = raw.methods[slot]
        code = raw.code(method)
        _need(code is not None and not method['access'] & (0x100 | 0x400),
              'Native or abstract target requires separate provider admission')
        _need(all(fact[key] == method[key] for key in ('name', 'descriptor', 'access'))
              and hashlib.sha256(code['bytes']).hexdigest() == fact['Code_SHA256']
              and fact['normal_entry'] == 'boom_m' + str(uid),
              'Original pending-method declaration or Code differs')
        roots.append(dict(Class=row['id'], UID=uid, name=method['name'], descriptor=method['descriptor'],
            Class_name=row['name'], Class_SHA256=fact['Class_SHA256'], Code_SHA256=fact['Code_SHA256'],
            Code_bytes=len(code['bytes']), declared_slot=slot, access=method['access'], loader=row['origin']['loader']))
    return dict(verified=True, original_method_roots=roots, missing_UIDs=pending,
                no_manually_chosen_method_list=True, Source_only=True, Native_executed=False,
                transitive_closure_selected=False, runtime_admission_complete=False, full_game_ready=False)
