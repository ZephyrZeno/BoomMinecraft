"""Run the self-authored loaded-Class JDK oracle; excluded from game delivery."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]

def need(value, message):
    if not value:
        raise ValueError(message)

def artifact(path):
    p = Path(path).resolve(strict=True)
    with p.open('rb') as stream:
        sha = hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))

def save(path, value):
    with Path(path).open('x',encoding='utf8',newline='\n') as stream:
        stream.write(json.dumps(value,indent=2)+'\n')
    return artifact(path)

def run(args):
    output = args.output.resolve()
    need(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored oracle output')
    source = ROOT/'java/reference/ClassLoaderFindLoadedReference.java'
    jdk = args.jdk.resolve(strict=True)
    version = re.search(r'^JAVA_VERSION="([^"]+)"$',(jdk/'release').read_text(encoding='utf8'),re.M)
    need(version is not None and version.group(1).split('.')[0] == '21', 'This reference profile requires JDK21')
    javac,java = [jdk/'bin'/(name+('.exe' if os.name == 'nt' else '')) for name in ('javac','java')]
    refs = [artifact(p) for p in (__file__,source,javac,java,jdk/'release',jdk/'lib/modules')]
    output.mkdir(parents=True)
    classes = output/'classes'
    classes.mkdir()
    commands = [
        [str(javac),'-encoding','UTF-8','-d',str(classes),str(source)],
        [str(java),'-Xshare:off','--add-opens=java.base/java.lang=ALL-UNNAMED','-cp',str(classes),
         'boom.reference.ClassLoaderFindLoadedReference'],
    ]
    save(output/'commands.json',dict(commands=commands,execute=args.execute_jdk,CDS='off',game_runtime=False))
    if not args.execute_jdk:
        print(json.dumps(dict(prepared_only=True,commands=artifact(output/'commands.json'),JVM_executed=False)),flush=True)
        return
    completed = []
    try:
        for index, command in enumerate(commands):
            with (output/(str(index)+'-stdout.log')).open('xb') as stdout, (output/(str(index)+'-stderr.log')).open('xb') as stderr:
                result = subprocess.run(command,cwd=ROOT,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
                    timeout=90,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            record = dict(index=index,exit_code=result.returncode,natural_termination=True)
            completed.append(record)
            save(output/(str(index)+'-result.json'),record)
            need(result.returncode == 0,'Preserved first JDK oracle failure '+str(index))
        observations = json.loads((output/'1-stdout.log').read_text(encoding='utf8'))
        need(observations['scope'] == 'development_JDK21_native_contract_only' and observations['CDS'] == 'off'
            and observations['passed'] == len(observations['cases']) == 30 and len(set(observations['cases'])) == 30
            and not observations['assembly_executed'] and not observations['game_started'], 'Complete self-authored reference oracle')
        for ref in refs:
            need(artifact(ref['path']) == ref, 'Oracle input changed')
        proof = save(output/'verification.json',dict(verified=True,scope='self_authored_JDK_reference_only',
            source=refs[1],inputs=refs,inputs_before_after_equal=True,observations=observations,jdk_version=version.group(1),
            output_classes=[artifact(p) for p in sorted(classes.rglob('*.class'))],commands=artifact(output/'commands.json'),
            original_Minecraft_Class_not_executed=True,assembly_runtime_executed=False,
            original_game_started=False,full_game_ready=False))
        print(json.dumps(proof),flush=True)
    except BaseException as error:
        save(output/'first-failure.json',dict(error=repr(error),completed=completed,
            scope='self_authored_development_JDK_reference_only',assembly_runtime_executed=False))
        raise

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jdk',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--execute-jdk',action='store_true')
    run(parser.parse_args())
