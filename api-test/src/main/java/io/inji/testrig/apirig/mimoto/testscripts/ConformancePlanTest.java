package io.inji.testrig.apirig.mimoto.testscripts;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.testng.ITest;
import org.testng.ITestContext;
import org.testng.ITestResult;
import org.testng.Reporter;
import org.testng.SkipException;
import org.testng.annotations.AfterClass;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import io.inji.testrig.apirig.mimoto.conformance.ConformanceDriverFactory;
import io.inji.testrig.apirig.mimoto.conformance.core.ConformanceModuleRunner;
import io.inji.testrig.apirig.mimoto.conformance.core.ConformanceRunReports;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceModuleScenario;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformancePlanConfig;
import io.inji.testrig.apirig.mimoto.conformance.core.config.ConformanceVariant;
import io.inji.testrig.apirig.mimoto.conformance.core.driver.ConformanceModuleDriver;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformancePlanModule;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.ConformanceSuiteClient;
import io.inji.testrig.apirig.mimoto.conformance.core.suite.SuitePlan;
import io.inji.testrig.apirig.mimoto.conformance.oid4vp.wallet.MimotoWalletClient;
import io.inji.testrig.apirig.mimoto.utils.MimotoUtil;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestException;
import io.mosip.testrig.apirig.utils.GlobalConstants;

/**
 * One TestNG case per module of a conformance plan. The {@code plan} parameter of the {@code
 * <test>} in the plan's suite file is the plan's folder path under {@code mimoto/Conformance/}. The
 * prerequisite tests in the same suite file (login, wallet, credential download) run before it.
 */
public class ConformancePlanTest extends MimotoUtil implements ITest {
	private static final Logger logger = Logger.getLogger(ConformancePlanTest.class);

	private static final String SESSION_COOKIE_CACHE_KEY = "GoogleLoginToken_all_Valid_Smoke_sessionCookie";
	private static final String WALLET_ID_CACHE_KEY = "CreateWallet_all_Valid_Smoke_sid_walletId";
	private static final String AUTHORIZE_URL_PLACEHOLDER = "$INJIWEB_AUTHORIZE_URL$";
	private static final String WALLET_JWKS_PLACEHOLDER = "\"$CONFORMANCE_WALLET_JWKS$\"";
	private static final String WALLET_JWKS_ENV = "CONFORMANCE_WALLET_JWKS";
	private static final String X509_WALLET_JWKS_PLACEHOLDER = "\"$CONFORMANCE_X509_WALLET_JWKS$\"";
	private static final String X509_WALLET_JWKS_ENV = "CONFORMANCE_X509_WALLET_JWKS";

	private ConformancePlanConfig plan;
	private ConformanceVariant variant;
	private ConformanceSuiteClient suite;

	/**
	 * Null when the plan was invalid or the suite refused it; {@link #planSetupError} says why.
	 */
	private SuitePlan suitePlan;

	/**
	 * Output folder for this plan run: the suite's HTML report, its signed zip and the module logs.
	 * Set in setUpPlan together with suitePlan.
	 */
	private File reportFolder;

	private String planSetupError;
	private boolean walletChecked;
	private String walletProblem;
	private String testCaseName = "";

	private static void skipUnlessSelected(String moduleName) {
		List<String> modulesToRun = ConformanceConfig.modulesToRun();
		if (!modulesToRun.isEmpty() && !modulesToRun.contains(moduleName)) {
			throw new SkipException("Not selected in conformance.modules");
		}
	}

	private static boolean isBlank(String s) {
		return s == null || s.isBlank();
	}

	@Override
	public String getTestName() {
		return testCaseName;
	}

	/**
	 * Data provider for runModule. Loads the plan and its selected variant, creates the plan on the
	 * suite, and returns the module names to run: those in plan.yml plus those the suite created.
	 * Errors reading plan.yml or config.json are thrown here. Errors while creating the suite plan are
	 * kept, and each module reports them (see setUpPlan).
	 */
	@DataProvider(name = "conformanceModuleNames")
	public Object[] conformanceModuleNames(ITestContext context) {
		String planKey = context.getCurrentXmlTest().getParameter("plan");
		plan = loadPlan(planKey);
		String variantName = System.getProperty("conformance.activeVariant");
		if (variantName == null) {
			throw new IllegalStateException("Conformance variant was not selected by ConformancePlanRunner");
		}
		variant = plan.variant(variantName);
		String reportDirectory = context.getCurrentXmlTest().getParameter(ConformanceRunReports.REPORT_DIRECTORY_PARAMETER);
		if (reportDirectory == null || reportDirectory.isBlank()) {
			throw new IllegalStateException("Conformance report directory was not supplied by ConformancePlanRunner");
		}
		reportFolder = new File(reportDirectory);
		suite = new ConformanceSuiteClient(ConformanceConfig.suiteBaseUrl(), ConformanceConfig.suiteApiToken(), ConformanceConfig.allowUntrustedTls());
		setUpPlan();

		Set<String> moduleNames = new LinkedHashSet<>(plan.moduleScenarios().keySet());
		if (suitePlan != null) {
			suitePlan.modules().forEach(module -> moduleNames.add(module.moduleName()));
		}
		return moduleNames.toArray();
	}

	private ConformancePlanConfig loadPlan(String planKey) {
		Path plansFolder = ConformancePlanConfig.plansFolder(getResourcePath());
		return ConformancePlanConfig.load(plansFolder, plansFolder.resolve(planKey));
	}

	/**
	 * Validates the plan's driver rules and variants, then creates the plan on the suite. Validation
	 * runs first, so an invalid plan.yml creates nothing on the suite. Any failure is kept in
	 * planSetupError, and every module of the plan reports it.
	 */
	private void setUpPlan() {
		try {
			ConformanceDriverFactory.validate(plan);
			String suiteConfig = variant.configuration(plan.suiteConfigTemplate())
					.replace(AUTHORIZE_URL_PLACEHOLDER, injiWebAuthorizeUrl());
			if (suiteConfig.contains(WALLET_JWKS_PLACEHOLDER)) {
				suiteConfig = suiteConfig.replace(WALLET_JWKS_PLACEHOLDER, walletJwks(WALLET_JWKS_ENV));
			}
			if (suiteConfig.contains(X509_WALLET_JWKS_PLACEHOLDER)) {
				suiteConfig = suiteConfig.replace(X509_WALLET_JWKS_PLACEHOLDER, walletJwks(X509_WALLET_JWKS_ENV));
			}
			suitePlan = suite.createPlan(plan.suitePlanName(), variant.selectionJson(), suiteConfig);
			Reporter.log("Conformance plan " + plan.displayName() + " (" + plan.key() + ", " + variant.name() + ") created as " + suitePlan.id() + " on " + suite.baseUrl() + " with modules " + suitePlan.modules().stream().map(ConformancePlanModule::moduleName).toList());
		} catch (RuntimeException e) {
			planSetupError = "Could not set up conformance plan " + plan.key() + ", variant " + variant.name() + ": " + e.getMessage();
			logger.error(planSetupError, e);
		}
	}

	/**
	 * Returns the selected JWKS (including its private keys). The environment variable with the
	 * _FILE suffix takes precedence over the variable holding JSON directly. Fails when neither is
	 * usable, so setUpPlan reports the cause on every module.
	 */
	private static String walletJwks(String environmentVariable) {
		String fileEnvironmentVariable = environmentVariable + "_FILE";
		String filePath = System.getenv(fileEnvironmentVariable);
		String json;
		if (filePath != null && !filePath.isBlank()) {
			Path file = Paths.get(filePath.trim());
			try {
				json = Files.readString(file);
			} catch (IOException e) {
				throw new IllegalStateException("Cannot read the wallet JWKS file named by " + fileEnvironmentVariable + ": " + file.toAbsolutePath(), e);
			}
		} else {
			json = System.getenv(environmentVariable);
			if (json == null || json.isBlank()) {
				throw new IllegalStateException("Set " + fileEnvironmentVariable + " to a file holding the wallet JWKS, or " + environmentVariable + " to the JWKS itself");
			}
		}
		json = json.trim();
		new JSONObject(json); // Fails here if the JWKS is not valid JSON.
		return json;
	}

	private String injiWebAuthorizeUrl() {
		return ApplnURI.replace(GlobalConstants.API_INTERNAL, "injiweb") + "/authorize";
	}

	/**
	 * Runs one suite module of the plan, as supplied by the conformanceModuleNames data provider.
	 */
	@Test(dataProvider = "conformanceModuleNames")
	public void runModule(String moduleName) throws AdminTestException {
		testCaseName = "Mimoto_Conformance_" + plan.key().replace('/', '_') + "_" + variant.name() + "_" + moduleName;

		requireHealthyTargetEnvironment();
		requirePlanReady();
		skipUnlessSelected(moduleName);
		ConformancePlanModule suiteModule = findSuiteModule(moduleName);
		ConformanceModuleScenario scenario = findScenario(moduleName);

		MimotoWalletClient wallet = loggedInWallet();
		requireWalletHoldsCredentials(wallet);

		ConformanceModuleRunner.Report report = runOnSuite(wallet, suiteModule, scenario);
		requireExpectedResult(moduleName, scenario, report);
	}

	/**
	 * Skips the module when the target environment failed its health check.
	 */
	private void requireHealthyTargetEnvironment() {
		if (HealthChecker.signalTerminateExecution) {
			throw new SkipException(GlobalConstants.TARGET_ENV_HEALTH_CHECK_FAILED + HealthChecker.healthCheckFailureMapS);
		}
	}

	private void requirePlanReady() throws AdminTestException {
		if (planSetupError != null) {
			throw new AdminTestException(planSetupError);
		}
	}

	private ConformancePlanModule findSuiteModule(String moduleName) {
		return suitePlan.modules().stream().filter(module -> module.moduleName().equals(moduleName)).findFirst().orElseThrow(() -> new SkipException("Not part of plan " + suitePlan.id() + " for the configured variant"));
	}

	private ConformanceModuleScenario findScenario(String moduleName) {
		ConformanceModuleScenario scenario = plan.moduleScenarios().get(moduleName);
		if (scenario == null) {
			throw new SkipException("No scenario for this module in " + plan.key() + "/plan.yml");
		}
		return scenario;
	}

	/**
	 * The wallet of the session the prerequisite tests logged in and created.
	 */
	private MimotoWalletClient loggedInWallet() {
		String sessionCookie = getFromCache(SESSION_COOKIE_CACHE_KEY);
		String walletId = getFromCache(WALLET_ID_CACHE_KEY);
		if (isBlank(sessionCookie) || isBlank(walletId)) {
			throw new SkipException("The login and wallet prerequisites produced no session or wallet id");
		}
		return new MimotoWalletClient(ApplnURI, sessionCookie, walletId, this::fetchRealXsrfToken);
	}

	/**
	 * Fails the module when the wallet holds no credentials, which means the credential download
	 * prerequisite failed. The check runs once per plan; later modules reuse its result.
	 */
	private void requireWalletHoldsCredentials(MimotoWalletClient wallet) throws AdminTestException {
		if (!walletChecked) {
			walletChecked = true;
			walletProblem = findWalletProblem(wallet);
		}
		if (walletProblem != null) {
			throw new AdminTestException(walletProblem);
		}
	}

	/**
	 * Returns why the wallet can't be used, or null when it holds credentials.
	 */
	private String findWalletProblem(MimotoWalletClient wallet) {
		try {
			return wallet.countCredentials() > 0 ? null : "The wallet has no credentials: the " + plan.credentialFormat() + " download prerequisite did not succeed";
		} catch (RuntimeException e) {
			return "Could not list the wallet's credentials: " + e.getMessage();
		}
	}

	/**
	 * Creates the driver for this plan and runs the module on the suite. A rig error becomes an
	 * AdminTestException, which fails the TestNG case.
	 */
	private ConformanceModuleRunner.Report runOnSuite(MimotoWalletClient wallet, ConformancePlanModule suiteModule, ConformanceModuleScenario scenario) throws AdminTestException {
		try {
			ConformanceModuleDriver driver = ConformanceDriverFactory.create(plan, suite, wallet);
			return new ConformanceModuleRunner(suite, driver, ConformanceConfig.moduleTimeoutSeconds(), reportFolder)
					.run(suitePlan, suiteModule, scenario);
		} catch (IllegalStateException e) {
			logger.error(e.getMessage(), e);
			throw new AdminTestException(e.getMessage());
		}
	}

	/**
	 * Fails the TestNG case unless the module ended with one of the plan's expected results. The
	 * message lists the suite's failure messages when there are any.
	 */
	private void requireExpectedResult(String moduleName, ConformanceModuleScenario scenario, ConformanceModuleRunner.Report report) throws AdminTestException {
		String walletNote = report.productProblem() != null ? ". Wallet: " + report.productProblem() : "";
		if (!report.hasEnded()) {
			throw new AdminTestException(moduleName + ": module still " + report.finalStatus() + " after " + ConformanceConfig.moduleTimeoutSeconds() + "s, left as is" + walletNote);
		}
		if (report.productProblem() != null) {
			throw new AdminTestException(moduleName + ": result " + report.result() + " but the wallet misbehaved" + walletNote);
		}
		if (!scenario.expectedResults().contains(report.result())) {
			List<String> failures = suite.getFailureMessages(report.testId());
			throw new AdminTestException(moduleName + ": result " + report.result() + ", expected " + scenario.expectedResults() + walletNote + (failures.isEmpty() ? "" : ". Suite failures: " + failures));
		}
	}

	/**
	 * Exports the suite's HTML report for the plan after its modules have run.
	 */
	@AfterClass(alwaysRun = true)
	public void exportPlanReport() {
		if (suitePlan == null) {
			return;
		}
		File index = suite.exportPlanAsHtml(suitePlan.id(), reportFolder);
		if (index != null) {
			String message = "Conformance suite report: " + index.getAbsolutePath();
			Reporter.log(message);
			logger.info(message);
		}
	}

	/**
	 * Stores the test case name on the result so reports use the plan and module name.
	 */
	@AfterMethod(alwaysRun = true)
	public void setResultTestName(ITestResult result) {
		result.setAttribute("TestCaseName", testCaseName);
	}
}
