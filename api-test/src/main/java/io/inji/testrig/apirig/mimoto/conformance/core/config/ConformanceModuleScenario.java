package io.inji.testrig.apirig.mimoto.conformance.core.config;

import java.util.Set;

import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceModuleResult;

/**
 * How a plan handles one suite module: the tester's {@code action}, interpreted by the plan's
 * driver, and the suite results that are acceptable for it. One entry under {@code modules:} in
 * plan.yml.
 */
public record ConformanceModuleScenario(String moduleName, String action,
										Set<ConformanceModuleResult> expectedResults) {
}
