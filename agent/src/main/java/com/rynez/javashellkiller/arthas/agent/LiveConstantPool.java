package com.rynez.javashellkiller.arthas.agent;

import java.io.UnsupportedEncodingException;

/**
 * Parses the raw JVMS constant pool byte array returned by JVMTI {@code GetConstantPool}.
 * Supports all JVMS constant pool tags from Java 8 through Java 25+ while remaining Java 6 compatible.
 */
public final class LiveConstantPool {
    private static final int TAG_UTF8 = 1;
    private static final int TAG_INTEGER = 3;
    private static final int TAG_FLOAT = 4;
    private static final int TAG_LONG = 5;
    private static final int TAG_DOUBLE = 6;
    private static final int TAG_CLASS = 7;
    private static final int TAG_STRING = 8;
    private static final int TAG_FIELDREF = 9;
    private static final int TAG_METHODREF = 10;
    private static final int TAG_INTERFACE_METHODREF = 11;
    private static final int TAG_NAME_AND_TYPE = 12;
    private static final int TAG_METHOD_HANDLE = 15;
    private static final int TAG_METHOD_TYPE = 16;
    private static final int TAG_DYNAMIC = 17;
    private static final int TAG_INVOKE_DYNAMIC = 18;
    private static final int TAG_MODULE = 19;
    private static final int TAG_PACKAGE = 20;

    private final int[] tags;
    private final Object[] values;
    private final int[] ref1;
    private final int[] ref2;

    private LiveConstantPool(int[] tags, Object[] values, int[] ref1, int[] ref2) {
        this.tags = tags;
        this.values = values;
        this.ref1 = ref1;
        this.ref2 = ref2;
    }

    public static LiveConstantPool parse(int constantPoolCount, byte[] bytes) {
        int size = Math.max(1, constantPoolCount);
        int[] tags = new int[size];
        Object[] values = new Object[size];
        int[] ref1 = new int[size];
        int[] ref2 = new int[size];
        if (bytes == null || bytes.length == 0) {
            return new LiveConstantPool(tags, values, ref1, ref2);
        }
        int pos = 0;
        for (int idx = 1; idx < size && pos < bytes.length; idx++) {
            int tag = bytes[pos++] & 0xFF;
            tags[idx] = tag;
            switch (tag) {
                case TAG_UTF8: {
                    if (pos + 2 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    int len = u2(bytes, pos);
                    pos += 2;
                    if (pos + len > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    values[idx] = decodeModifiedUtf8(bytes, pos, len);
                    pos += len;
                    break;
                }
                case TAG_INTEGER:
                    if (pos + 4 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    values[idx] = Integer.valueOf(s4(bytes, pos));
                    pos += 4;
                    break;
                case TAG_FLOAT:
                    if (pos + 4 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    values[idx] = Float.valueOf(Float.intBitsToFloat(s4(bytes, pos)));
                    pos += 4;
                    break;
                case TAG_LONG:
                    if (pos + 8 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    values[idx] = Long.valueOf(s8(bytes, pos));
                    pos += 8;
                    idx++;
                    break;
                case TAG_DOUBLE:
                    if (pos + 8 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    values[idx] = Double.valueOf(Double.longBitsToDouble(s8(bytes, pos)));
                    pos += 8;
                    idx++;
                    break;
                case TAG_CLASS:
                case TAG_STRING:
                case TAG_METHOD_TYPE:
                case TAG_MODULE:
                case TAG_PACKAGE:
                    if (pos + 2 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    ref1[idx] = u2(bytes, pos);
                    pos += 2;
                    break;
                case TAG_FIELDREF:
                case TAG_METHODREF:
                case TAG_INTERFACE_METHODREF:
                case TAG_NAME_AND_TYPE:
                case TAG_DYNAMIC:
                case TAG_INVOKE_DYNAMIC:
                    if (pos + 4 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    ref1[idx] = u2(bytes, pos);
                    ref2[idx] = u2(bytes, pos + 2);
                    pos += 4;
                    break;
                case TAG_METHOD_HANDLE:
                    if (pos + 3 > bytes.length) { return new LiveConstantPool(tags, values, ref1, ref2); }
                    ref1[idx] = bytes[pos] & 0xFF;
                    ref2[idx] = u2(bytes, pos + 1);
                    pos += 3;
                    break;
                default:
                    return new LiveConstantPool(tags, values, ref1, ref2);
            }
        }
        return new LiveConstantPool(tags, values, ref1, ref2);
    }

    public int size() {
        return tags.length;
    }

    public String utf8(int index) {
        if (!inBounds(index) || tags[index] != TAG_UTF8) {
            return null;
        }
        return (String) values[index];
    }

    public String resolveClass(int index) {
        if (!inBounds(index) || tags[index] != TAG_CLASS) {
            return "?class#" + index;
        }
        String name = utf8(ref1[index]);
        return name == null ? "?class#" + index : name;
    }

    public MemberRef resolveMember(int index) {
        if (!inBounds(index)) {
            return new MemberRef("?", "?", "?");
        }
        int tag = tags[index];
        if (tag != TAG_FIELDREF && tag != TAG_METHODREF && tag != TAG_INTERFACE_METHODREF) {
            return new MemberRef("?", "?", "?");
        }
        String owner = resolveClass(ref1[index]);
        int nt = ref2[index];
        String name = inBounds(nt) && tags[nt] == TAG_NAME_AND_TYPE ? utf8(ref1[nt]) : "?";
        String desc = inBounds(nt) && tags[nt] == TAG_NAME_AND_TYPE ? utf8(ref2[nt]) : "?";
        return new MemberRef(owner, name == null ? "?" : name, desc == null ? "?" : desc);
    }

    public InvokeDynamicRef resolveInvokeDynamic(int index) {
        if (!inBounds(index) || tags[index] != TAG_INVOKE_DYNAMIC) {
            return new InvokeDynamicRef(-1, "?", "?");
        }
        int bsmIdx = ref1[index];
        int nt = ref2[index];
        String name = inBounds(nt) && tags[nt] == TAG_NAME_AND_TYPE ? utf8(ref1[nt]) : "?";
        String desc = inBounds(nt) && tags[nt] == TAG_NAME_AND_TYPE ? utf8(ref2[nt]) : "?";
        return new InvokeDynamicRef(bsmIdx, name == null ? "?" : name, desc == null ? "?" : desc);
    }

    public String resolveLdc(int index) {
        if (!inBounds(index)) {
            return "CP#" + index;
        }
        switch (tags[index]) {
            case TAG_INTEGER:
                return "INT:" + values[index];
            case TAG_FLOAT:
                return "FLOAT:" + Float.floatToRawIntBits(((Float) values[index]).floatValue());
            case TAG_LONG:
                return "LONG:" + values[index];
            case TAG_DOUBLE:
                return "DOUBLE:" + Double.doubleToRawLongBits(((Double) values[index]).doubleValue());
            case TAG_STRING: {
                String s = utf8(ref1[index]);
                return "STR:" + (s == null ? "" : s);
            }
            case TAG_CLASS:
                return "CLASS:" + resolveClass(index);
            case TAG_METHOD_TYPE: {
                String d = utf8(ref1[index]);
                return "MT:" + (d == null ? "?" : d);
            }
            case TAG_METHOD_HANDLE: {
                MemberRef member = resolveMember(ref2[index]);
                return "MH:" + ref1[index] + ":" + member.owner + "." + member.name + member.descriptor;
            }
            case TAG_DYNAMIC: {
                int nt = ref2[index];
                String name = inBounds(nt) ? utf8(ref1[nt]) : "?";
                String desc = inBounds(nt) ? utf8(ref2[nt]) : "?";
                return "CONDY:" + name + ":" + desc;
            }
            default:
                return "TAG" + tags[index];
        }
    }

    private boolean inBounds(int index) {
        return index > 0 && index < tags.length;
    }

    private static int u2(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int s4(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static long s8(byte[] b, int off) {
        return (((long) s4(b, off)) << 32) | (s4(b, off + 4) & 0xFFFFFFFFL);
    }

    private static String decodeModifiedUtf8(byte[] bytes, int offset, int length) {
        boolean modifiedNul = false;
        for (int i = 0; i < length - 1; i++) {
            if ((bytes[offset + i] & 0xFF) == 0xC0 && (bytes[offset + i + 1] & 0xFF) == 0x80) {
                modifiedNul = true;
                break;
            }
        }
        if (!modifiedNul) {
            try {
                return new String(bytes, offset, length, "UTF-8");
            } catch (UnsupportedEncodingException impossible) {
                return new String(bytes, offset, length);
            }
        }
        StringBuilder out = new StringBuilder(length);
        int i = offset;
        int end = offset + length;
        while (i < end) {
            int c = bytes[i++] & 0xFF;
            if ((c & 0x80) == 0) {
                out.append((char) c);
            } else if ((c & 0xE0) == 0xC0 && i < end) {
                int c2 = bytes[i++] & 0xFF;
                out.append((char) (((c & 0x1F) << 6) | (c2 & 0x3F)));
            } else if ((c & 0xF0) == 0xE0 && i + 1 < end) {
                int c2 = bytes[i++] & 0xFF;
                int c3 = bytes[i++] & 0xFF;
                out.append((char) (((c & 0x0F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F)));
            } else {
                out.append((char) c);
            }
        }
        return out.toString();
    }

    public static final class MemberRef {
        public final String owner;
        public final String name;
        public final String descriptor;

        public MemberRef(String owner, String name, String descriptor) {
            this.owner = owner;
            this.name = name;
            this.descriptor = descriptor;
        }
    }

    public static final class InvokeDynamicRef {
        public final int bootstrapIndex;
        public final String name;
        public final String descriptor;

        public InvokeDynamicRef(int bootstrapIndex, String name, String descriptor) {
            this.bootstrapIndex = bootstrapIndex;
            this.name = name;
            this.descriptor = descriptor;
        }
    }
}
