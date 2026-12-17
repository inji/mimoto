package io.inji.testrig.apirig.mimoto.conformance.core;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Set;

import org.apache.log4j.Logger;
import org.testng.Reporter;

import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceModuleScenario;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceDriverOutcome;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceModuleDriver;
import io.inji.testrig.apirig.mimoto.conformance.core.evidence.EvidenceImageRenderer;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceModuleResult;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceModuleStatus;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformancePlanModule;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceSuiteClient;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.SuitePlan;

/**
 * Runs one suite module: starts it, lets the driver act once the suite reports it WAITING, then
 * waits for the suite to end it.
 *
 * <p>The rig waits at most {@code conformance.moduleTimeoutSeconds} for each step. If the product
 * never responds, the rig stops waiting and reports the module as not ended. It never cancels a
 * module, so the suite report shows only what the product did. The suite itself stops a module that
 * stays idle in WAITING for six hours; the rig does not wait for that.
 */
public final class ConformanceModuleRunner {
	private static final Logger logger = Logger.getLogger(ConformanceModuleRunner.class);
	private static final int POLL_INTERVAL_MS = 2000;
	private final ConformanceSuiteClient suite;
	private final ConformanceModuleDriver driver;
	private final long timeoutSeconds;
	private final File suiteLogFolder;

	/**
	 * Creates a runner for one suite module. Suite logs are written to suiteLogFolder.
	 */
	public ConformanceModuleRunner(ConformanceSuiteClient suite, ConformanceModuleDriver driver, long timeoutSeconds, File suiteLogFolder) {
		this.suite = suite;
		this.driver = driver;
		this.timeoutSeconds = timeoutSeconds;
		this.suiteLogFolder = suiteLogFolder;
	}

	/**
	 * Runs one module of the plan from start to end and returns what the suite reported.
	 *
	 * @throws IllegalStateException if the module can't be started, or if talking to the suite or the
	 *                               driver fails while the module runs. The module is left as it is on the suite.
	 */
	public Report run(SuitePlan plan, ConformancePlanModule module, ConformanceModuleScenario scenario) {
		String name = module.moduleName();
		String testId;
		try {
			testId = suite.startModule(plan.id(), module);
		} catch (RuntimeException e) {
			throw new IllegalStateException(name + ": could not start the module on the suite: " + e.getMessage(), e);
		}
		Reporter.log("Conformance module " + name + " test id " + testId + " (" + suite.baseUrl() + "/log-detail.html?log=" + testId + ")");

		ConformanceDriverOutcome outcome = ConformanceDriverOutcome.notDriven();
		ConformanceModuleStatus status;
		try {
			ConformanceModuleStatus reachedState = suite.waitForState(testId, Set.of(ConformanceModuleStatus.WAITING, ConformanceModuleStatus.FINISHED), timeoutSeconds);
			if (reachedState == ConformanceModuleStatus.WAITING) {
				outcome = driver.run(testId, scenario);
			}
			status = waitUntilEnded(name, testId, outcome);
		} catch (RuntimeException e) {
			throw new IllegalStateException(name + ": rig error, module " + testId + " left as is in the suite: " + e.getMessage(), e);
		} finally {
			saveSuiteLog(name, testId);
		}
		ConformanceModuleResult result = suite.getModuleResult(testId);
		Reporter.log("Conformance module " + name + ": status=" + status + " result=" + result + (outcome.productProblem() != null ? " wallet: " + outcome.productProblem() : ""));
		return new Report(testId, status, result, outcome.productProblem());
	}

	/**
	 * Polls until the suite ends the module. Once the product has refused a request, fills the
	 * module's screenshot placeholders with its responses. Refreshes the status once on timeout.
	 */
	private ConformanceModuleStatus waitUntilEnded(String moduleName, String testId, ConformanceDriverOutcome outcome) {
		long deadline = System.currentTimeMillis() + timeoutSeconds * 1000L;
		while (System.currentTimeMillis() < deadline) {
			ConformanceModuleStatus status = suite.getModuleStatus(testId);
			if (status.hasEnded()) {
				return status;
			}
			if (outcome.productRefused()) {
				for (String placeholder : suite.getPendingScreenshotPlaceholders(testId)) {
					suite.uploadScreenshot(testId, placeholder, EvidenceImageRenderer.toPngDataUri("mimoto response - " + moduleName, outcome.responseLog()));
					Reporter.log("Uploaded wallet evidence to placeholder " + placeholder);
				}
			}
			Sleep.millis(POLL_INTERVAL_MS);
		}
		return suite.getModuleStatus(testId);
	}

	/**
	 * Writes the suite's log for the module into suiteLogFolder. A failure is logged as a warning,
	 * never thrown, so it can't hide the module's result.
	 */
	private void saveSuiteLog(String moduleName, String testId) {
		try {
			Files.createDirectories(suiteLogFolder.toPath());
			Files.writeString(new File(suiteLogFolder, moduleName + "-" + testId + ".json").toPath(), suite.getModuleLog(testId).toString(2));
		} catch (IOException | RuntimeException e) {
			logger.warn("Unable to save suite log for " + testId + ": " + e.getMessage());
		}
	}

	/**
	 * The outcome of one module run.
	 *
	 * @param testId         the suite's id for the module
	 * @param finalStatus    the suite's last reported status for the module
	 * @param result         the suite's result for the module
	 * @param productProblem unexpected product behaviour found by the driver, or null
	 */
	public record Report(String testId, ConformanceModuleStatus finalStatus, ConformanceModuleResult result,
						 String productProblem) {
		/**
		 * Returns true once the suite has reported the module as ended.
		 */
		public boolean hasEnded() {
			return finalStatus != null && finalStatus.hasEnded();
		}
	}
}
