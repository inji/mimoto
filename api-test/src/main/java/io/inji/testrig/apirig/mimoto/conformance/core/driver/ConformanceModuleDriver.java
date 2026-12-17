package io.inji.testrig.apirig.mimoto.conformance.core.driver;

import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceModuleScenario;

/**
 * Drives the product under test (wallet, issuer or verifier) the way a tester would, once a suite
 * module is {@code WAITING}. It never cancels a module or steers its result; it reports what the
 * product did in the returned {@link ConformanceDriverOutcome}.
 */
public interface ConformanceModuleDriver {
	ConformanceDriverOutcome run(String testId, ConformanceModuleScenario scenario);
}
