"""Discover complete original resource-body cohorts, without admitting execution.

Package membership only discovers candidates. Locked Class bytes, declarations,
method slots, Code digests and the original ResourceBundle ancestry are checked
independently. Arbitrary original getContents bytecode is retained: no handwritten
array initializer, body-size rule or target UID/PC substitution is used.
"""
from pathlib import Path
import hashlib
import importlib.util

spec = importlib.util.spec_from_file_location('resource_body_original_Class',
    Path(__file__).with_name('verify-translation-ir.py'))
RAW = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RAW)
PREFIXES = ('sun/text/resources/', 'sun/util/resources/')
MODULES = {'bootstrap': 'jdk:java.base', 'platform': 'jdk:jdk.localedata'}
DESCRIPTOR = '()[[Ljava/lang/Object;'


def need(value, message):
    if not value:
        raise ValueError(message)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def qualify(classes, selection, read_original, *, loaders=('bootstrap',)):
    """Return every unselected ordinary resource body within the explicit scope.

    The reader must provide pinned original Class bytes. Compiler availability,
    dependency selection, actual Code ownership and runtime admission remain
    separate requirements. Caller-owned catalogues and selections never mutate.
    """
    need(callable(read_original) and isinstance(loaders, tuple) and loaders
         and len(set(loaders)) == len(loaders) and set(loaders) <= MODULES.keys(),
         'Pinned reader and explicit unique supported loader scope required')
    catalog = {row['id']: row for row in classes}
    names = {(row['origin']['loader'], row['name']): row for row in classes}
    need(len(catalog) == len(names) == len(classes)
         and all(type(cid) is int and cid >= 0 for cid in catalog), 'Unique nominal classes required')
    selected_classes = {row['class_id'] for row in selection['selected_classes']}
    need(len(selected_classes) == len(selection['selected_classes']), 'Unique selected Class states required')
    selected, functions = selection['selected_methods'], selection['selected_function_sha256']
    cache, scanned, excluded, roots = {}, [], [], []

    def original(cls):
        cid, origin = cls['id'], cls['origin']
        if cid not in cache:
            need(not origin.get('generated') and not origin.get('transformed')
                 and origin['source_id'] == MODULES.get(origin['loader'])
                 and origin['java_class_major'] == 65, 'Original locked JDK21 module Class required')
            blob = read_original(cls)
            need(isinstance(blob, bytes) and len(blob) >= 8 and sha(blob) == origin['sha256']
                 and int.from_bytes(blob[6:8], 'big') == origin['java_class_major'],
                 'Exact original Class bytes/version required')
            raw = RAW.Source(blob)
            need(raw.name == cls['name'] and raw.parent == (cls['superclass'] or '')
                 and raw.access == cls['access'] and raw.interfaces == cls['interfaces']
                 and len(raw.methods) == len(cls['method_ids'])
                 and len(set(cls['method_ids'])) == len(cls['method_ids']),
                 'Complete original Class declarations and method slots required')
            cache[cid] = raw
        return cache[cid]

    for cls in sorted(classes, key=lambda row: row['id']):
        if cls['origin']['loader'] not in loaders or not cls['name'].startswith(PREFIXES):
            continue
        raw = original(cls)
        scanned.append(cls['id'])
        candidates = [(uid, method, raw.code(method))
            for uid, method in zip(cls['method_ids'], raw.methods)
            if method['name'] == 'getContents' and method['descriptor'] == DESCRIPTOR]
        if not candidates:
            continue
        ancestry, node, active = [], cls, set()
        while node is not None:
            need(node['id'] not in active, 'Acyclic complete original ancestry required')
            active.add(node['id'])
            parsed = original(node)
            ancestry.append(parsed.name)
            if not parsed.parent:
                break
            node = names.get(('bootstrap', parsed.parent))
            need(node is not None, 'Complete original bootstrap ancestors required')
        family = 'java/util/ResourceBundle' in ancestry
        for uid, method, code in candidates:
            need(type(uid) is int and uid >= 0, 'Original nominal method UID required')
            if code is None or method['access'] & 0x508 or not family:
                excluded.append(dict(UID=uid, Class=cls['id'],
                    reason='Not ordinary instance Java Code in the original ResourceBundle family'))
                continue
            fact = dict(class_id=cls['id'], name=method['name'], descriptor=method['descriptor'],
                        source_sha256=cls['origin']['sha256'], code_sha256=sha(code['bytes']))
            if str(uid) in selected:
                need(selected[str(uid)] == fact, 'Already-selected original body identity differs')
                continue
            need('boom_m' + str(uid) not in functions and 'boom_m' + str(uid) + '_body' not in functions,
                 'An already-provided procedure is not unselected original Code')
            roots.append(dict(UID=uid, Class=cls['id'], owner=raw.name, loader=cls['origin']['loader'],
                name=method['name'], descriptor=method['descriptor'], access=method['access'],
                original_Class_SHA256=cls['origin']['sha256'], Code_SHA256=sha(code['bytes']),
                Code_bytes=len(code['bytes']), original_ResourceBundle_ancestry=ancestry,
                Class_state_selected=cls['id'] in selected_classes, already_selected_Code=False))
    roots.sort(key=lambda row: row['UID'])
    need(len({row['UID'] for row in roots}) == len(roots), 'Unique original body cohort UIDs required')
    requests = [dict(class_id=row['Class'], method_id=row['UID'],
        class_sha256=row['original_Class_SHA256'], code_sha256=row['Code_SHA256'],
        name=row['name'], descriptor=row['descriptor']) for row in roots]
    return dict(verified=True, Source_only=True, loaders=list(loaders), package_prefixes=list(PREFIXES),
        original_method_roots=roots, ordinary_compiler_requests=requests,
        original_Classes_scanned=scanned, original_Classes_reparsed=len(cache),
        excluded_original_methods=excluded, source_ready_methods=len(roots),
        original_Code_bytes=sum(row['Code_bytes'] for row in roots),
        complete_scoped_original_inventory=True, Class_or_Code_selection_mutated=False,
        compiler_availability_and_machine_admission_still_required=True, new_Java_Code_supplied=0,
        actual_graph_installed=False, Native_executed=False, full_game_ready=False)
