package com.rynez.javashellradar.agent.utils;


import java.io.File;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;


public class LogUtils {
    public static File log_file = null;
    public static File result_file = null;
    public static File markdown_result_file = null;
    public static File progress_file = null;

    public static File getLogFile() {
        File log_directory = new File(PathUtils.getCurrentDirectory(), "logs");
        if(!log_directory.exists()){
            log_directory.mkdirs();
        }
        return new File(log_directory, "javashellradar.log");
    }

    public static void logit(String content){
        if(log_file == null){
            log_file = getLogFile();
        }
        Timestamp createTime = new Timestamp(System.currentTimeMillis());
        String eventTime = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ").format(createTime);

        PathUtils.appendTextToFile(log_file, eventTime + "  "+ content);
    }

    public static void result(String content){
        if(result_file == null){
            result_file = new File(PathUtils.getCurrentDirectory(), "result.txt");
        }
        PathUtils.writeTextToFile(result_file, content);
    }

    public static void resetOutputFiles(){
        log_file = null;
        result_file = null;
        markdown_result_file = null;
        progress_file = null;
    }

    public static void markdownResult(String content){
        if(markdown_result_file == null){
            markdown_result_file = new File(PathUtils.getCurrentDirectory(), "result.md");
        }
        PathUtils.writeTextToFile(markdown_result_file, content);
    }

    public static File getProgressFile(){
        if(progress_file == null){
            progress_file = new File(PathUtils.getCurrentDirectory(), "progress.log");
        }
        return progress_file;
    }

    public static void resetProgress(){
        PathUtils.writeTextToFile(getProgressFile(), "");
    }

    public static void progress(String content){
        Timestamp createTime = new Timestamp(System.currentTimeMillis());
        String eventTime = new SimpleDateFormat("HH:mm:ss").format(createTime);
        String safe = TerminalTextEscaper.escape(content);
        PathUtils.appendTextToFile(getProgressFile(), "[" + eventTime + "] " + safe);
        logit(safe);
    }

}
