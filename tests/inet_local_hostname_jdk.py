"""Locked local JDK development reference, not a game execution fallback."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    classes = out / 'classes'
    classes.mkdir()
    source = ROOT / 'tests/fixtures/InetLocalHostnameFixture.java'
    javac, java = args.java_home/'bin/javac.exe', args.java_home/'bin/java.exe'
    inputs = [artifact(source), artifact(javac), artifact(java), artifact(args.java_home/'lib/modules'), artifact(__file__)]
    commands = []
    for stage, argv in [('compile', [str(javac), '-encoding', 'UTF-8', '-d', str(classes), str(source)]),
        ('reference', [str(java), '-Xmx64m', '--add-opens=java.base/java.net=ALL-UNNAMED',
                       '-cp', str(classes), 'InetLocalHostnameFixture'])]:
        with (out/(stage+'.log')).open('xb') as stdout, (out/(stage+'.stderr.log')).open('xb') as stderr:
            process = subprocess.run(argv, cwd=out, stdout=stdout, stderr=stderr,
                                     creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert process.returncode == 0, stage
        commands.append(dict(stage=stage, argv=argv, exit_code=0, CreateNoWindow=True))
    rows = {}
    for line in (out/'reference.log').read_text('ascii').splitlines():
        key, value = line.split('=', 1)
        assert key not in rows and len(value) % 4 == 0
        rows[key] = [int(value[at:at+4],16) for at in range(0,len(value),4)]
    assert len(rows) == 35 and rows['native.4'] == rows['native.6'] and rows['jnu.encoding']
    for ref in inputs:
        assert artifact(ref['path']) == ref
    result = dict(verified=True, reference_cases=34, native_declaration_queries=2, decoder_reference_cases=32,
        observations=rows, commands=commands, inputs=inputs, JVM_reference_only=True, JVM_game_fallback=False,
        controlled_bytes_not_injected_into_JNI_hostname=True, full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,proof=artifact(out/'verification.json'),reference_cases=34)),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--java-home',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
