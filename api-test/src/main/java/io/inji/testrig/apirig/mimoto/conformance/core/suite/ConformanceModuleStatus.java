package io.inji.testrig.apirig.mimoto.conformance.core.suite;

/**
 * Where a module is in its life on the suite. Mirrors the suite's {@code TestModule.Status}.
 */
public enum ConformanceModuleStatus {
	NOT_YET_CREATED, CREATED, CONFIGURED, RUNNING,
	/**
	 * The module waits for the tester to act.
	 */
	WAITING,
	/**
	 * Stopped before completion.
	 */
	INTERRUPTED, FINISHED;

	/**
	 * Maps a status string from the suite to its constant. Throws IllegalStateException if unknown.
	 */
	public static ConformanceModuleStatus fromSuite(String value) {
		for (ConformanceModuleStatus status : values()) {
			if (status.name().equals(value)) {
				return status;
			}
		}
		throw new IllegalStateException("Unknown conformance module status '" + value + "'");
	}

	/**
	 * Returns true for the terminal statuses, INTERRUPTED and FINISHED.
	 */
	public boolean hasEnded() {
		return this == INTERRUPTED || this == FINISHED;
	}
}
