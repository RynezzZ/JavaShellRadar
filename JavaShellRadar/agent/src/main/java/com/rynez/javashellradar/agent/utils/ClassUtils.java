package com.rynez.javashellradar.agent.utils;

import com.rynez.javashellradar.agent.common.ClassDumpTransformer;

import java.io.File;
import java.lang.annotation.Annotation;
import java.lang.instrument.Instrumentation;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ClassUtils {
    public static Class<?> dumpClass(Instrumentation inst, String classPattern, boolean isRegEx, String code){
        Set<Class<?>> allClasses = SearchUtils.searchClassOnly(inst, classPattern, isRegEx, code);
        if(allClasses.iterator().hasNext()){
            Class<?> c = allClasses.iterator().next();
            ClassDumpTransformer transformer = new ClassDumpTransformer(allClasses);
            InstrumentationUtils.retransformClasses(inst, transformer, allClasses);
            Map<Class<?>, File> classFiles = transformer.getDumpResult();
            transformer.dumpJavaIfNecessary(c, classFiles);
            return c;
        }else{
            LogUtils.logit(classPattern + " NoSuchElementException");
        }
        return null;
    }

    public static synchronized void storeAllLoadedClassesName(File fp, Class<?>[] classes){
        for (Class<?> cls : classes) {
            try{
                ClassLoader loader = cls.getClassLoader();
                String loaderName = loader == null ? "bootstrap" : loader.getClass().getName();
                String loaderHash = loader == null ? "bootstrap" : Integer.toHexString(loader.hashCode());
                PathUtils.appendTextToFile(fp, cls.getName() + " | " + Integer.toHexString(cls.hashCode()) + " | " + loaderName + " | " + loaderHash);
            }catch (Throwable t){
                try{
                    String className = cls == null ? "null" : cls.getName();
                    String classHash = cls == null ? "null" : Integer.toHexString(cls.hashCode());
                    PathUtils.appendTextToFile(fp, className + " | " + classHash + " | null | null");
                }catch (Throwable t1){
                    LogUtils.logit("store loaded class name failed, error: " + t1.getClass().getName());
                }
            }
        }
    }

    public static Boolean isUseAnnotations(Class<?> clazz, List<String> annotations){
        try{
            Annotation[] da = clazz.getDeclaredAnnotations();
            if(da.length > 0){
                for(Annotation _da: da){
                    for(String _annotation: annotations){
                        if(_da.annotationType().getName().equals(_annotation)){
                            return true;
                        }
                    }
                }
            }
        }catch (Throwable ignored){
        }
        return false;
    }
}
