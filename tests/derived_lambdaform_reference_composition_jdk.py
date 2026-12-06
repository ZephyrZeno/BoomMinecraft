"""Run the exact captured composition in a development JDK, never in delivery."""
from pathlib import Path
import argparse,importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
L=load('composition_reference_JDK_runner',ROOT/'tests/derived_lambdaform_leaf_jdk.py')
H=load('composition_reference_JDK_projection',ROOT/'scripts/normal-lambda-initializer-source.py')
JAVA=r'''import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
public class CompositionReference {
  static void check(boolean v){if(!v)throw new AssertionError();}
  static String hash(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
  static final List<String> calls=new ArrayList<>();
  static Object input,mid,output;static int fail;
  static final RuntimeException FIRST=new IllegalStateException("first"),SECOND=new IllegalArgumentException("second");
  static Object first(Object arg){check(arg==input);calls.add("g");if(fail==1)throw FIRST;return mid;}
  static Object second(Object arg){check(arg==mid);calls.add("f");if(fail==2)throw SECOND;return output;}
  public static void main(String[] args)throws Throwable {
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));
    Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"),species=Class.forName("java.lang.invoke.BoundMethodHandle$Species_LL");
    for(Class<?> c:new Class<?>[]{lf,species,MethodHandle.class,MethodHandles.class})try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")){System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);Object data=form.get(MethodHandles.identity(Object.class));
    MethodType type=MethodType.methodType(Object.class,Object.class);
    MethodHandle g=MethodHandles.lookup().findStatic(CompositionReference.class,"first",type),f=MethodHandles.lookup().findStatic(CompositionReference.class,"second",type);
    MethodHandle ctor=trusted.findConstructor(species,MethodType.methodType(void.class,MethodType.class,lf,Object.class,Object.class));
    int cases=0;Set<Class<?>> identities=Collections.newSetFromMap(new IdentityHashMap<>());
    for(int round=0;round<2;round++){
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&identities.add(cls));cases++;
      MethodHandle entry=hidden.findStatic(cls,args[1],MethodType.methodType(Object.class,Object.class,Object.class));
      Object receiver=ctor.invokeWithArguments(type,data,f,g);
      for(int mode=0;mode<4;mode++){
        fail=0;input=mode==3?null:new Object();mid=mode==1?null:new Object();output=mode==2?null:new Object();calls.clear();
        Object actual=(Object)entry.invokeExact(receiver,input);check(actual==output&&calls.equals(List.of("g","f")));cases++;
      }
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data);cases++;
      for(int stage=1;stage<=2;stage++){
        fail=stage;calls.clear();try{Object ignored=(Object)entry.invokeExact(receiver,input);throw new AssertionError(ignored);}
        catch(RuntimeException ex){check(ex==(stage==1?FIRST:SECOND)&&calls.equals(stage==1?List.of("g"):List.of("g","f")));cases++;}
      }
      fail=0;calls.clear();
      try{Object ignored=(Object)entry.invokeExact((Object)null,input);throw new AssertionError(ignored);}catch(NullPointerException ex){check(calls.isEmpty());cases++;}
      try{Object ignored=(Object)entry.invokeExact(new Object(),input);throw new AssertionError(ignored);}catch(ClassCastException ex){check(calls.isEmpty());cases++;}
      Object badFirst=ctor.invokeWithArguments(type,data,f,new Object());
      try{Object ignored=(Object)entry.invokeExact(badFirst,input);throw new AssertionError(ignored);}catch(ClassCastException ex){check(calls.isEmpty());cases++;}
      Object nullFirst=ctor.invokeWithArguments(type,data,f,null);
      try{Object ignored=(Object)entry.invokeExact(nullFirst,input);throw new AssertionError(ignored);}catch(NullPointerException ex){check(calls.isEmpty());cases++;}
      Object nullSecond=ctor.invokeWithArguments(type,data,null,g);
      try{Object ignored=(Object)entry.invokeExact(nullSecond,input);throw new AssertionError(ignored);}catch(NullPointerException ex){check(calls.equals(List.of("g")));cases++;}
    }
    System.out.println("CASES "+cases);
  }
}
'''
run,SOURCE_INVERSE=H.project(L.run,[
    ("'LeafReference.java'","'CompositionReference.java'"),
    ("m['descriptor']=='(Ljava/lang/Object;)I'","m['name']=='invoke'"),
    ("'LeafReference'","'CompositionReference'"),('cases==30','cases==26')],dict(JAVA=JAVA,__file__=__file__))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','compiler-slots','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
