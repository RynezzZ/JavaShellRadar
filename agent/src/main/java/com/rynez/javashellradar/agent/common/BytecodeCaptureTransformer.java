package com.rynez.javashellradar.agent.common;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.IllegalClassFormatException;
import java.security.ProtectionDomain;
import java.util.Set;

public class BytecodeCaptureTransformer implements ClassFileTransformer {
    private final Class<?>[] classesToCapture;
    private final byte[][] bytecodeByIndex;

    public BytecodeCaptureTransformer(Set<Class<?>> classesToCapture) {
        this.classesToCapture = classesToCapture == null ? new Class[0] : classesToCapture.toArray(new Class[classesToCapture.size()]);
        this.bytecodeByIndex = new byte[this.classesToCapture.length][];
    }

    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer)
            throws IllegalClassFormatException {
        try {
            if (classBeingRedefined == null || classfileBuffer == null) {
                return null;
            }
            for (int i = 0; i < classesToCapture.length; i++) {
                if (classesToCapture[i] == classBeingRedefined) {
                    bytecodeByIndex[i] = classfileBuffer;
                    break;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    public byte[] getBytecode(Class<?> clazz) {
        if (clazz == null) {
            return null;
        }
        for (int i = 0; i < classesToCapture.length; i++) {
            if (classesToCapture[i] == clazz) {
                return bytecodeByIndex[i];
            }
        }
        return null;
    }
}
