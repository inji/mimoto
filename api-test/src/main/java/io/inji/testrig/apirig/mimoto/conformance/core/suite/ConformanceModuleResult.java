package io.inji.testrig.apirig.mimoto.conformance.core.suite;

/**
 * What the suite concludes for a module. Mirrors the suite's {@code TestModule.Result}.
 */
public enum ConformanceModuleResult {
	PASSED, FAILED, WARNING,
	/**
	 * Needs a human to look at the evidence.
	 */
	REVIEW,
	/**
	 * Could not be completed.
	 */
	SKIPPED,
	/**
	 * The suite gave no result for the module. The rig reads this when the result is blank, for
	 * example while the module is still running.
	 */
	UNKNOWN;

	/**
	 * Maps a result string from the suite to its constant. Throws IllegalStateException if
	 * unknown.
	 */
	public static ConformanceModuleResult fromSuite(String value) {
		for (ConformanceModuleResult result : values()) {
			if (result.name().equals(value)) {
				return result;
			}
		}
		throw new IllegalStateException("Unknown conformance module result '" + value + "'");
	}
}
