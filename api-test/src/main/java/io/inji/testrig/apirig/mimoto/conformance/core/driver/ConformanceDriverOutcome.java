package io.inji.testrig.apirig.mimoto.conformance.core.driver;

/**
 * What came out of a driver's steps for one module.
 *
 * @param responseLog    the product's responses, rendered into the suite's screenshot placeholders
 *                       when the product refused
 * @param productRefused true only when the product itself refused, the one case where a screenshot
 *                       shows a real error
 * @param productProblem unexpected product behaviour, or null. Goes to the api-test report only,
 *                       never to the suite
 */
public record ConformanceDriverOutcome(String responseLog, boolean productRefused, String productProblem) {

	/**
	 * The driver took no steps, e.g. the module ended before it was waiting for the tester.
	 */
	public static ConformanceDriverOutcome notDriven() {
		return new ConformanceDriverOutcome("", false, null);
	}

	/**
	 * Outcome for a module the driver finished without a problem.
	 */
	public static ConformanceDriverOutcome completed(String responseLog) {
		return new ConformanceDriverOutcome(responseLog, false, null);
	}

	/**
	 * Outcome for a module where the wallet refused the request.
	 */
	public static ConformanceDriverOutcome refused(String responseLog) {
		return new ConformanceDriverOutcome(responseLog, true, null);
	}

	/**
	 * Outcome for a module that failed in a way the scenario did not expect; problem describes it.
	 */
	public static ConformanceDriverOutcome unexpected(String responseLog, String problem) {
		return new ConformanceDriverOutcome(responseLog, false, problem);
	}
}
