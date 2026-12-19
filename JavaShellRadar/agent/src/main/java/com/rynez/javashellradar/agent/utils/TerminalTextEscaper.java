package com.rynez.javashellradar.agent.utils;

/** Renders untrusted runtime text as one terminal-safe line without ANSI or control injection. */
public final class TerminalTextEscaper {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private TerminalTextEscaper() { }

    public static String escape(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder result = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            char current = value.charAt(i);
            if (current == '\b') {
                result.append("\\b");
            } else if (current == '\f') {
                result.append("\\f");
            } else if (current == '\n') {
                result.append("\\n");
            } else if (current == '\r') {
                result.append("\\r");
            } else if (current == '\t') {
                result.append("\\t");
            } else if (isUnsafe(current)) {
                appendUnicodeEscape(result, current);
            } else {
                result.append(current);
            }
        }
        return result.toString();
    }

    public static boolean isUnsafe(char value) {
        int type = Character.getType(value);
        return type == Character.CONTROL || type == Character.FORMAT
                || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR;
    }

    private static void appendUnicodeEscape(StringBuilder result, char value) {
        result.append("\\u")
                .append(HEX[(value >>> 12) & 0x0f])
                .append(HEX[(value >>> 8) & 0x0f])
                .append(HEX[(value >>> 4) & 0x0f])
                .append(HEX[value & 0x0f]);
    }
}
