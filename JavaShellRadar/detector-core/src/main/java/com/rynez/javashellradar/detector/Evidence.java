package com.rynez.javashellradar.detector;

public class Evidence {
    private final String detectorName;
    private final String ruleName;
    private final String description;
    private final int score;
    private final String tag;

    public Evidence(String detectorName, String ruleName, String description, int score, String tag) {
        this.detectorName = detectorName;
        this.ruleName = ruleName;
        this.description = description;
        this.score = score;
        this.tag = tag;
    }

    public String getDetectorName() {
        return detectorName;
    }

    public String getRuleName() {
        return ruleName;
    }

    public String getDescription() {
        return description;
    }

    public int getScore() {
        return score;
    }

    public String getTag() {
        return tag;
    }
}
