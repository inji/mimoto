package io.inji.testrig.apirig.mimoto.testrunner;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.apache.log4j.Logger;
import org.testng.TestListenerAdapter;
import org.testng.TestNG;
import org.testng.xml.internal.Parser;
import org.testng.xml.XmlSuite;

import io.inji.testrig.apirig.mimoto.conformance.core.ConformanceRunReports;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformancePlanConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceVariant;
import io.inji.testrig.apirig.mimoto.testscripts.ConformancePlanTest;
import io.inji.testrig.apirig.mimoto.utils.MimotoConfigManager;
import io.inji.testrig.apirig.mimoto.utils.MimotoUtil;
import io.mosip.testrig.apirig.testrunner.BaseTestCase;
import io.mosip.testrig.apirig.testrunner.ExtractResource;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestUtil;
import io.mosip.testrig.apirig.utils.AuthTestsUtil;
import io.mosip.testrig.apirig.utils.ConfigManager;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.GlobalMethods;
import io.mosip.testrig.apirig.utils.SkipTestCaseHandler;
import io.mosip.testrig.apirig.utils.S3Adapter;

/**
 * Entry point for OpenID conformance runs. Each selected plan runs from its own suite file,
 * testNgXmlFiles/conformance/&lt;plan key&gt;.xml, one after the other. {@link InjiTestRunner} runs only the
 * suite files at the top level of testNgXmlFiles whose names contain "mastertestsuite", so the two
 * runs never trigger each other.
 *
 * <pre>
 * java -Denv.endpoint=... -Denv.user=... -Denv.testLevel=smokeAndRegression \
 *   -cp apitest-mimoto-*-jar-with-dependencies.jar \
 *   io.inji.testrig.apirig.mimoto.testrunner.ConformancePlanRunner
 * </pre>
 */
public class ConformancePlanRunner {
	private static final Logger logger = Logger.getLogger(ConformancePlanRunner.class);

	/**
	 * Runs the selected conformance plans and exits with a non-zero status if the run fails.
	 */
	public static void main(String[] args) {
		int exitCode = 1;
		ConformanceRunReports reports = null;
		boolean configLoaded = false;
		try {
			reports = ConformanceRunReports.create(Path.of("testng-report", "conformance"));
			logger.info("** ------------- Mimoto Conformance Run Started ------------- **");
			logger.info("Conformance run reports: " + reports.directory().toAbsolutePath());
			String runType = InjiTestRunner.getRunType();
			BaseTestCase.setRunContext(runType, InjiTestRunner.jarUrl);
			ExtractResource.removeOldMosipTestTestResource();
			if (runType.equalsIgnoreCase("JAR")) {
				ExtractResource.extractCommonResourceFromJar();
			} else {
				ExtractResource.copyCommonResources();
			}
			AdminTestUtil.init();
			MimotoConfigManager.init();
			configLoaded = true;
			BaseTestCase.initialize();
			if (!runType.equalsIgnoreCase("JAR")) {
				AuthTestsUtil.removeOldMosipTempTestResource();
			}
			AdminTestUtil.initiateMimotoTest();
			BaseTestCase.currentModule = BaseTestCase.runContext + GlobalConstants.MIMOTO;
			BaseTestCase.certsForModule = BaseTestCase.currentModule;
			SkipTestCaseHandler.loadTestcaseToBeSkippedList("testCaseSkippedList.txt");
			GlobalMethods.setModuleNameAndReCompilePattern(MimotoConfigManager.getproperty("moduleNamePattern"));
			MimotoUtil.setLogLevel();
			ConformanceConfig.suiteBaseUrl(); // fail before any test runs if it is missing
			List<ConformancePlanConfig> plans = selectedPlans();
			MimotoConfigManager.getEsignetBaseUrl();

			HealthChecker healthcheck = new HealthChecker();
			healthcheck.setCurrentRunningModule(GlobalConstants.MIMOTO);
			new Thread(healthcheck).start();

			AdminTestUtil.fetchAndStoreCsrfToken();
			exitCode = runPlans(plans, reports) ? 0 : 1;
		} catch (Exception e) {
			logger.error("Conformance run failed: " + e.getMessage(), e);
		} finally {
			HealthChecker.bTerminate = true;
			if (reports != null) {
				try {
					reports.writeIndex(exitCode == 0 ? "PASSED" : "FAILED");
					logger.info("Conformance run index: " + reports.directory().resolve("index.html").toAbsolutePath());
					if (configLoaded && "yes".equalsIgnoreCase(ConfigManager.getPushReportsToS3())) {
						String location = reports.upload(new S3Adapter(), ConfigManager.getS3Account(), GlobalConstants.MIMOTO);
						logger.info("Complete conformance run uploaded: " + location);
					}
				} catch (Exception e) {
					logger.error("Unable to finalize or upload conformance reports; local files retained: " + e.getMessage(), e);
					exitCode = 1;
					try {
						reports.writeIndex("FAILED");
					} catch (IOException indexError) {
						logger.error("Unable to update conformance run status", indexError);
					}
				}
			}
		}

		System.exit(exitCode);
	}

	/**
	 * The plans named in conformance.plans, or every plan when it is empty. Fails on an unknown
	 * name.
	 */
	private static List<ConformancePlanConfig> selectedPlans() {
		List<String> plansToRun = ConformanceConfig.plansToRun();
		List<ConformancePlanConfig> allPlans = ConformancePlanConfig.loadAll(ConformancePlanConfig.plansFolder(AdminTestUtil.getResourcePath()));
		List<String> unknown = plansToRun.stream().filter(key -> allPlans.stream().noneMatch(plan -> plan.key().equals(key))).toList();
		if (!unknown.isEmpty()) {
			throw new IllegalStateException("Unknown plan(s) in conformance.plans: " + unknown);
		}
		List<ConformancePlanConfig> plans = allPlans.stream().filter(plan -> plansToRun.isEmpty() || plansToRun.contains(plan.key())).toList();
		if (plans.isEmpty()) {
			throw new IllegalStateException("No conformance plans found");
		}
		List<String> withoutTestNgSuiteXml = plans.stream().filter(plan -> !testNgSuiteXml(plan).isFile()).map(plan -> testNgSuiteXml(plan).getAbsolutePath()).toList();
		if (!withoutTestNgSuiteXml.isEmpty()) {
			throw new IllegalStateException("Missing suite file(s) for selected plans: " + withoutTestNgSuiteXml);
		}
		return plans;
	}

	/**
	 * Returns the TestNG suite XML that runs one plan, under testNgXmlFiles/conformance/.
	 */
	private static File testNgSuiteXml(ConformancePlanConfig plan) {
		File workingDirectory = new File(System.getProperty("user.dir"));
		boolean windows = System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("windows");
		File testNgXmlRoot = windows || InjiTestRunner.getRunType().equals("IDE")
				? workingDirectory
				: new File(workingDirectory.getParentFile(), "inji");
		return new File(testNgXmlRoot, "testNgXmlFiles/conformance/" + plan.key() + ".xml");
	}

	/**
	 * Runs the plans one after the other, each with its own prerequisites. The run scope is limited
	 * to the plan's prerequisite test cases because the prerequisite yml files also hold cases this
	 * run must not execute. The cache of earlier results goes back to its starting state before
	 * every plan, so one plan can't pick up another's session or wallet.
	 *
	 * @return true only when every plan had a passing conformance module and no test failed
	 */
	private static boolean runPlans(List<ConformancePlanConfig> plans, ConformanceRunReports reports) throws IOException {
		Map<String, String> startingCache = new HashMap<>(AdminTestUtil.autoGeneratedIDValueCache);
		boolean allPassed = true;

		for (ConformancePlanConfig plan : plans) {
			for (ConformanceVariant variant : plan.variants()) {
				logger.info("Running conformance plan " + plan.displayName() + " (" + plan.key() + ", " + variant.name() + ")");
				AdminTestUtil.autoGeneratedIDValueCache.clear();
				AdminTestUtil.autoGeneratedIDValueCache.putAll(startingCache);
				MimotoUtil.testCasesInRunScope.clear();
				MimotoUtil.testCasesInRunScope.addAll(plan.prerequisiteTestCaseIds());
				BaseTestCase.setReportName(GlobalConstants.MIMOTO + "-conformance-" + plan.key().replace('/', '-') + "-" + variant.name());
				Path variantDirectory = reports.variantDirectory(plan.key(), variant.name());
				String outputDirectory = Path.of("").toAbsolutePath().relativize(variantDirectory.toAbsolutePath())
						.resolve("testng").toString();
				// The framework's report code (EmailableReport) reads this property. InjiTestRunner sets it
				// with the same spelling, so keep the two in step.
				System.setProperty("testng.outpur.dir", outputDirectory);
				TestNG testNg = new TestNG();
				TestListenerAdapter listener = new TestListenerAdapter();
				testNg.addListener(listener);
				List<XmlSuite> suites = new Parser(testNgSuiteXml(plan).getAbsolutePath()).parseToList();
				for (XmlSuite xmlSuite : suites) {
					xmlSuite.getParameters().put(ConformanceRunReports.REPORT_DIRECTORY_PARAMETER,
							variantDirectory.resolve("suite").toAbsolutePath().toString());
				}
				testNg.setXmlSuites(suites);
				testNg.setOutputDirectory(outputDirectory);
				System.setProperty("conformance.activeVariant", variant.name());
				try {
					testNg.run();
				} finally {
					System.clearProperty("conformance.activeVariant");
				}
				boolean modulePassed = listener.getPassedTests().stream()
						.anyMatch(result -> result.getTestClass().getRealClass() == ConformancePlanTest.class);
				if (!modulePassed) {
					logger.error("No conformance module passed for plan " + plan.key() + ", variant " + variant.name());
				}
				allPassed &= modulePassed && !testNg.hasFailure();
			}
		}
		return allPassed;
	}
}
