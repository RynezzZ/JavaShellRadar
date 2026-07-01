package com.rynez.javashellradar.agent.common;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.security.ProtectionDomain;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

public class BytecodeCaptureTransformer implements ClassFileTransformer {
    private final Set<Class<?>> classesToCapture;
    private final Map<Class<?>, byte[]> bytecodeByClass = new HashMap<Class<?>, byte[]>();

    public BytecodeCaptureTransformer(Set<Class<?>> classesToCapture) {
        this.classesToCapture = classesToCapture;
    }

    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer)
            throws IllegalClassFormatException {
        if (classBeingRedefined != null && classesToCapture.contains(classBeingRedefined) && classfileBuffer != null) {
            bytecodeByClass.put(classBeingRedefined, classfileBuffer);
        }
        return null;
    }

    public byte[] getBytecode(Class<?> clazz) {
        return bytecodeByClass.get(clazz);
    }
}
