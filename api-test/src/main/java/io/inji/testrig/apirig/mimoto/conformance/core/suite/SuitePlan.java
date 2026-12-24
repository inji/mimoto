package io.inji.testrig.apirig.mimoto.conformance.core.suite;

import java.util.List;

/**
 * A plan created on the conformance suite.
 */
public record SuitePlan(String id, List<ConformancePlanModule> modules) {
}
