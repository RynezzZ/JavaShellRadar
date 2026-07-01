package com.rynez.javashellradar.detector;

import com.rynez.javashellradar.detector.score.RiskLevel;
import com.rynez.javashellradar.detector.score.RiskScore;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class DetectionResult {
    private final String className;
    private final String classLoaderName;
    private final String classLoaderHash;
    private final String location;
    private final List<Evidence> evidenceList = new ArrayList<Evidence>();
    private final Set<String> tags = new LinkedHashSet<String>();
    private int score;
    private String sha256;

    public DetectionResult(DetectionContext context) {
        this.className = context == null ? null : context.getClassName();
        this.classLoaderName = context == null ? null : context.getClassLoaderName();
        this.classLoaderHash = context == null ? null : context.getClassLoaderHash();
        this.location = context == null ? null : context.getLocation();
    }

    public void addEvidence(Evidence evidence) {
        if (evidence == null) {
            return;
        }
        evidenceList.add(evidence);
        score += evidence.getScore();
        if (evidence.getTag() != null && evidence.getTag().length() > 0) {
            tags.add(evidence.getTag());
        }
    }

    public boolean hasEvidence() {
        return !evidenceList.isEmpty();
    }

    public String getClassName() {
        return className;
    }

    public String getClassLoaderName() {
        return classLoaderName;
    }

    public String getClassLoaderHash() {
        return classLoaderHash;
    }

    public String getLocation() {
        return location;
    }

    public String getSha256() {
        return sha256;
    }

    public void setSha256(String sha256) {
        this.sha256 = sha256;
    }

    public int getScore() {
        return score;
    }

    public RiskLevel getRiskLevel() {
        return RiskScore.levelOf(score);
    }

    public List<Evidence> getEvidenceList() {
        return Collections.unmodifiableList(evidenceList);
    }

    public Set<String> getTags() {
        return Collections.unmodifiableSet(tags);
    }
}
