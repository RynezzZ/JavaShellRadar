package com.rynez.javashellradar.detector.score;

public final class RiskScore {
    public static final int LOW = 10;
    public static final int MEDIUM = 30;
    public static final int HIGH = 60;
    public static final int CRITICAL = 90;

    private RiskScore() {
    }

    public static RiskLevel levelOf(int score) {
        if (score >= CRITICAL) {
            return RiskLevel.CRITICAL;
        }
        if (score >= HIGH) {
            return RiskLevel.HIGH;
        }
        if (score >= MEDIUM) {
            return RiskLevel.MEDIUM;
        }
        if (score > 0) {
            return RiskLevel.LOW;
        }
        return RiskLevel.NONE;
    }
}
