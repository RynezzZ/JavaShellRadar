package com.rynez.javashellradar.agent.utils;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;

public class PathUtils {
    private static final String UTF_8 = "UTF-8";
    private static String currentDirectory = null;

    public static void setCurrentDirectory(String directory){
        currentDirectory = directory;
    }

    public static String getCurrentJarPath() throws Exception {
        return new File(PathUtils.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath();
    }

    public static String getCurrentDirectory(){
        if(currentDirectory != null && currentDirectory.length() > 0){
            return currentDirectory;
        }
        try{
            return new File(getCurrentJarPath()).getParent();
        }catch (Exception e){
            return new File(".").getAbsolutePath();
        }
    }

    public static File getStorePath(Class clazz, boolean isClass){
        String className = clazz.getName();
        ClassLoader classLoader = clazz.getClassLoader();
        String dumpType = isClass ? "class" : "java";
        File dumpDir = new File(PathUtils.getCurrentDirectory(), dumpType);
        String sanitizedClassPath = sanitizeClassRelativePath(className) + "." + dumpType;
        if (classLoader != null){
            String loaderDir = sanitizePathSegment(classLoader.getClass().getName())
                    + "-" + Integer.toHexString(System.identityHashCode(classLoader));
            return new File(dumpDir, loaderDir + File.separator + sanitizedClassPath);
        }
        return new File(dumpDir, sanitizedClassPath);
    }

    static String sanitizeClassRelativePath(String className) {
        if (className == null || className.length() == 0) {
            return "unknown";
        }
        String[] parts = className.split("\\.");
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                out.append(File.separatorChar);
            }
            out.append(sanitizePathSegment(parts[i]));
        }
        return out.length() == 0 ? "unknown" : out.toString();
    }

    static String sanitizePathSegment(String segment) {
        if (segment == null || segment.length() == 0) {
            return "_";
        }
        StringBuilder out = new StringBuilder(segment.length());
        for (int i = 0; i < segment.length(); i++) {
            char c = segment.charAt(i);
            if (c < 0x20 || c == ':' || c == '*' || c == '?' || c == '"'
                    || c == '<' || c == '>' || c == '|' || c == '/' || c == '\\'
                    || TerminalTextEscaper.isUnsafe(c)) {
                out.append("_u").append(Integer.toHexString(c)).append('_');
            } else {
                out.append(c);
            }
        }
        String cleaned = out.toString();
        if (".".equals(cleaned) || "..".equals(cleaned)) {
            return "_" + cleaned + "_";
        }
        if (cleaned.length() > 160) {
            cleaned = cleaned.substring(0, 120) + "_" + Integer.toHexString(segment.hashCode());
        }
        return cleaned;
    }

    public static String getFileContent(File file){
        if(file == null || !file.isFile()){
            return "";
        }
        BufferedReader reader = null;
        try{
            reader = new BufferedReader(new InputStreamReader(new FileInputStream(file), UTF_8));
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[4096];
            int n;
            while((n = reader.read(buf)) >= 0){
                sb.append(buf, 0, n);
            }
            return sb.toString();
        }catch (IOException e){
            return "";
        }finally{
            if(reader != null){
                try{
                    reader.close();
                }catch (IOException ignored){
                }
            }
        }
    }

    public static void addTextToFile(File f, String content, boolean append){
        PrintWriter out = null;
        try{
            File parent = f.getParentFile();
            if(parent != null && !parent.exists()){
                parent.mkdirs();
            }
            if(!f.exists()){
                f.createNewFile();
            }
            out = new PrintWriter(new BufferedWriter(
                    new OutputStreamWriter(new FileOutputStream(f, append), UTF_8)));
            out.println(content == null ? "" : content);
            out.flush();
        }catch (IOException e){
            e.printStackTrace();
        }finally{
            if(out != null){
                out.close();
            }
        }
    }

    public static void appendTextToFile(File f, String content){
        addTextToFile(f, content, true);
    }

    public static void writeTextToFile(File f, String content){
        addTextToFile(f, content, false);
    }

    public static void writeByteArrayToFile(File file, byte[] data){
        try{
            writeByteArrayToFile(file, data, false);
        }catch (IOException e){
            e.printStackTrace();
        }
    }

    public static void writeByteArrayToFile(File file, byte[] data, boolean append) throws IOException {
        OutputStream out = null;
        try {
            out = openOutputStream(file, append);
            out.write(data);
            out.close();
            out = null;
        } finally {
            try {
                if (out != null) {
                    out.close();
                }
            } catch (IOException e) {
                // ignore
            }
        }
    }

    public static FileOutputStream openOutputStream(File file, boolean append) throws IOException {
        if (file.exists()) {
            if (file.isDirectory()) {
                throw new IOException("File '" + file + "' exists but is a directory");
            }
            if (!file.canWrite()) {
                throw new IOException("File '" + file + "' cannot be written to");
            }
        } else {
            File parent = file.getParentFile();
            if (parent != null) {
                if (!parent.mkdirs() && !parent.isDirectory()) {
                    throw new IOException("Directory '" + parent + "' could not be created");
                }
            }
        }
        return new FileOutputStream(file, append);
    }
}
