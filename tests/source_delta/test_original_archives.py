"""Original Code replay must read application JARs and JDK image Classes separately."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('tested_original_archive_replay', ROOT / 'scripts/original-source-delta.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def main(args):
    out = args.output.resolve()
    M.require(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored output required')
    out.mkdir(parents=True)
    summary = json.loads(args.summary.read_bytes())
    wanted = {'java/lang/Throwable', 'io/netty/util/internal/logging/Log4J2LoggerFactory'}
    classes = {row['name']: row for line in args.classes.open(encoding='utf8')
               if (row := json.loads(line))['name'] in wanted}
    M.require(set(classes) == wanted, 'Original fixture Classes required')
    inputs = [M.artifact(path) for path in (__file__, M.__file__, args.summary, args.classes)]
    cases = []
    for name, cls in classes.items():
        raw, refs = M.original_class(summary, cls)
        M.require(len(raw) > 8 and refs, 'Original Class and backing identities')
        inputs += refs
        cases.append(dict(case=name, major=int.from_bytes(raw[6:8], 'big'), backing=refs))

    def reject(name, callback):
        try:
            callback()
        except (ValueError, KeyError, zipfile.BadZipFile):
            cases.append(dict(case=name, rejected=True))
            return
        raise AssertionError('Invalid original input accepted: ' + name)

    original = classes['io/netty/util/internal/logging/Log4J2LoggerFactory']
    for field, value in (('sha256', '0' * 64), ('java_class_major', 65),
                         ('generated', True), ('transformed', True),
                         ('source_id', 'unlocked.jar'), ('jar_entry', '../outside.class')):
        cls = deepcopy(original)
        cls['origin'][field] = value
        reject('application origin ' + field, lambda row=cls: M.original_class(summary, row))
    changed = deepcopy(summary)
    record = changed['frames']['original_input_files'][original['origin']['source_id']]
    record['digest']['sha256'] = '0' * 64
    reject('changed original archive', lambda: M.original_class(changed, original))
    cls = deepcopy(classes['java/lang/Throwable'])
    cls['origin']['source_id'] = 'jdk:java.logging'
    reject('system module identity', lambda: M.original_class(summary, cls))
    cls['origin']['source_id'] = 'jdk:java.base'
    cls['origin']['jar_entry'] = '../../outside.class'
    reject('system image traversal', lambda: M.original_class(summary, cls))
    broken = out / 'broken.jar'
    broken.write_bytes(b'not a zip archive')
    changed = deepcopy(summary)
    changed['frames']['original_input_files'][original['origin']['source_id']] = M.artifact(broken)
    reject('invalid locked archive structure', lambda: M.original_class(changed, original))
    for ref in inputs:
        M.checked(ref)
    report = dict(verified=True, source_only=True, cases=cases, count=len(cases), inputs=inputs,
                  inputs_before_after_equal=True, Native_executed=False, JVM_executed=False, complete_game=False)
    (out / 'verification.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), evidence=M.artifact(out / 'verification.json'))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('summary', 'classes', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    main(parser.parse_args())
