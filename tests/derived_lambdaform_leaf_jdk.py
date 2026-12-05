"""Run the captured original LF bytes in a development JDK, never in delivery."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]
JAVA=r'''import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
public class LeafReference {
  static void check(boolean value) { if(!value) throw new AssertionError(); }
  static String hash(byte[] value) throws Exception {return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));}
  public static void main(String[] args) throws Throwable {
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));
    Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"), species=Class.forName("java.lang.invoke.BoundMethodHandle$Species_I");
    for(Class<?> c:new Class<?>[]{lf,species,MethodHandle.class,MethodHandles.class}) {
      try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")) {System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    }
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);
    MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);
    Object data=form.get(MethodHandles.constant(int.class,17));
    MethodHandle constructor=trusted.findConstructor(species,MethodType.methodType(void.class,MethodType.class,lf,int.class));
    int[] values={0,1,-1,Integer.MIN_VALUE,Integer.MAX_VALUE,0x12345678};
    int cases=0;
    Set<Class<?>> classes=Collections.newSetFromMap(new IdentityHashMap<>());
    for(int value:values) {
      Object receiver=constructor.invokeWithArguments(MethodType.methodType(int.class),data,value);
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);
      Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&classes.add(cls));cases++;
      MethodHandle entry=hidden.findStatic(cls,args[1],MethodType.methodType(int.class,Object.class));
      check((int)entry.invokeExact(receiver)==value);cases++;
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data);cases++;
      try {int ignored=(int)entry.invokeExact((Object)null);throw new AssertionError(ignored);}catch(NullPointerException expected){cases++;}
      try {int ignored=(int)entry.invokeExact(new Object());throw new AssertionError(ignored);}catch(ClassCastException expected){cases++;}
    }
    System.out.println("CASES "+cases);
  }
}
'''


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    inputs=[]
    def read(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    proofref=artifact(args.definition_source);proof=read(proofref);bindingref=artifact(args.original_bindings);bindings=read(bindingref)
    blobref=proof['class_file'];assert artifact(blobref['path'])==blobref;inputs.append(blobref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    jdk=args.jdk.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';inputs +=[artifact(__file__),artifact(jdk/'release'),artifact(java),artifact(javac)]
    source=out/'LeafReference.java';source.write_text(JAVA,encoding='utf8');entry=next(m['name']for m in read(artifact(args.compiler_slots))['slots'][0]['methods']if m['descriptor']=='(Ljava/lang/Object;)I')
    results=[]
    for label,command in [('compile',[str(javac),'-encoding','UTF-8','-d',str(out),str(source)]),('run',[str(java),'-Xint','--add-opens=java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(out),'LeafReference',blobref['path'],entry])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(command,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));results.append(dict(argv=command,exit_code=0,log=artifact(out/(label+'.log'))))
    lines=(out/'run.log').read_text().splitlines();actual={line.split()[1]:line.split()[2]for line in lines if line.startswith('CLASS ')}
    expected={row['name']:row['class_file']['digest']['sha256']for row in bindings['types'].values()if row['name']in actual};assert actual==expected and len(actual)==4
    cases=int(next(line.split()[1]for line in lines if line.startswith('CASES ')));assert cases==30
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,definition_source=proofref,original_bindings=bindingref,case_count=cases,loaded_original_Class_SHA256=actual,commands=results,inputs=inputs,Java_source=artifact(source),development_JDK_reference_only=True,native_or_Game_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=cases,verification=artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','compiler-slots','jdk','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
