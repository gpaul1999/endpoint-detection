package io.endpointhunter.model;

public enum RiskLevel {
    LOW, MEDIUM, HIGH, CRITICAL;

    public boolean isHigherThan(RiskLevel other) {
        return this.ordinal() > other.ordinal();
    }
}
