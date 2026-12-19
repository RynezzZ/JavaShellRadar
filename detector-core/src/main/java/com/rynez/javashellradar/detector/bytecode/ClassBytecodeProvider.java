package com.rynez.javashellradar.detector.bytecode;

public interface ClassBytecodeProvider {
    byte[] getBytecode(Class targetClass);
}
