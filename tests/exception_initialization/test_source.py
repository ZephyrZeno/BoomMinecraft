"""Source identity regressions using the project's locked original java.base."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('tested_initialization_exception_source',
                                            ROOT / 'scripts/normal-exception-initialization-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def main(args):
    out = args.output.resolve()
    M.S.check(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored output required')
    out.mkdir(parents=True)
    refs = [M.S.artifact(path) for path in (__file__, M.__file__, args.summary, args.classes)]
    refs.append(M.S.artifact(ROOT / 'native/providers/normal_exception_initialization.asm.inc'))
    summary = M.S.read(args.summary)
    classes = [row for line in args.classes.open(encoding='utf8')
               if (row := json.loads(line))['name'] in M.TYPE_NAMES and row['origin']['loader'] == 'bootstrap']
    value = M.model(summary, classes)
    cases = ['all four original classes, inherited fields and three exact Java Code declarations']
    M.S.check(value == M.model(summary, deepcopy(classes)), 'Source model deterministic')
    M.S.check(not value['original_Java_callbacks_executed'] and
              value['constructor_binding'] == 'original_Java_Code', 'Recipe does not claim execution')
    cases.append('deterministic recipe distinguishes source bindings from execution')

    def reject(name, callback):
        try:
            callback()
        except ValueError:
            cases.append(name)
            return
        raise AssertionError('Invalid source accepted: ' + name)

    reject('missing original class', lambda: M.model(summary, classes[1:]))
    reject('duplicate bootstrap identity', lambda: M.model(summary, classes + classes[:1]))
    for key, replacement in (('source_id', 'foreign'), ('generated', True), ('sha256', '0' * 64)):
        changed = deepcopy(classes)
        changed[0]['origin'][key] = replacement
        reject('altered source origin ' + key, lambda rows=changed: M.model(summary, rows))
    changed = deepcopy(classes)
    changed[0]['superclass'] = 'java/lang/String'
    reject('altered superclass', lambda: M.model(summary, changed))
    changed = deepcopy(classes)
    changed[0]['method_ids'].pop()
    reject('altered method inventory', lambda: M.model(summary, changed))
    for field, replacement in (('descriptor', '()V'), ('access', 9), ('class_sha256', '0' * 64)):
        changed = deepcopy(value)
        changed['methods']['initialize_cause'][field] = replacement
        reject('altered callback ' + field, lambda row=changed: M.assembly(row))
    changed = deepcopy(value)
    changed['types']['java/lang/Error']['type_id'] += 1
    reject('class/type identity mismatch', lambda: M.assembly(changed))
    changed = deepcopy(value)
    changed['runtime_assembly_sha256'] = '0' * 64
    reject('stale assembly callback model', lambda: M.assembly(changed))
    assembly = M.assembly(value)
    (out / 'model.json').write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')
    (out / 'provider.asm').write_text(assembly, encoding='utf8', newline='\n')
    for ref in refs:
        M.S.check(M.S.artifact(ref['path']) == ref, 'Source input changed: ' + ref['path'])
    result = dict(verified=True, source_only=True, cases=cases, count=len(cases), inputs=refs,
                  inputs_before_after_equal=True, original_Java_callbacks_executed=False,
                  model=M.S.artifact(out / 'model.json'), assembly=M.S.artifact(out / 'provider.asm'))
    M.S.write(out / 'verification.json', result)
    print(json.dumps(dict(verified=True, cases=len(cases), evidence=M.S.artifact(out / 'verification.json'))), flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ('summary', 'classes', 'output'):
        cli.add_argument('--' + key, type=Path, required=True)
    main(cli.parse_args())
