package io.inji.testrig.apirig.mimoto.testscripts;

import java.util.List;
import java.util.Map;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.testng.ITest;
import org.testng.ITestContext;
import org.testng.ITestResult;
import org.testng.Reporter;
import org.testng.SkipException;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import io.inji.testrig.apirig.mimoto.utils.MimotoConfigManager;
import io.inji.testrig.apirig.mimoto.utils.MimotoUtil;
import io.mosip.testrig.apirig.dto.OutputValidationDto;
import io.mosip.testrig.apirig.dto.TestCaseDTO;
import io.mosip.testrig.apirig.testrunner.HealthChecker;
import io.mosip.testrig.apirig.utils.AdminTestException;
import io.mosip.testrig.apirig.utils.AuthenticationTestException;
import io.mosip.testrig.apirig.utils.GlobalConstants;
import io.mosip.testrig.apirig.utils.OutputValidationUtil;
import io.mosip.testrig.apirig.utils.ReportUtil;
import io.mosip.testrig.apirig.utils.SecurityXSSException;
import io.restassured.response.Response;

public class PostWithPathParamsAndCookie extends MimotoUtil implements ITest {
	private static final Logger logger = Logger.getLogger(PostWithPathParamsAndCookie.class);
	protected String testCaseName = "";
	public String pathParams = null;
	Response response  = null;

	@BeforeClass
	public static void setLogLevel() {
		if (MimotoConfigManager.IsDebugEnabled())
			logger.setLevel(Level.ALL);
		else
			logger.setLevel(Level.ERROR);
	}

	/**
	 * get current testcaseName
	 */
	@Override
	public String getTestName() {
		return testCaseName;
	}

	/**
	 * Data provider class provides test case list
	 *
	 * @return object of data provider
	 */
	@DataProvider(name = "testcaselist")
	public Object[] getTestCaseList(ITestContext context) {
		String ymlFile = context.getCurrentXmlTest().getLocalParameters().get("ymlFile");
		pathParams = context.getCurrentXmlTest().getLocalParameters().get("pathParams");
		logger.info("Started executing yml: " + ymlFile);
		return getYmlTestData(ymlFile);
	}

	/**
	 * Test method for OTP Generation execution
	 *
	 * @param objTestParameters
	 * @param testScenario
	 * @param testcaseName
	 * @throws AuthenticationTestException
	 * @throws AdminTestException
	 */
	@Test(dataProvider = "testcaselist")
	public void test(TestCaseDTO testCaseDTO)
			throws AuthenticationTestException, AdminTestException, SecurityXSSException {

		testCaseName = testCaseDTO.getTestCaseName();
		testCaseDTO = MimotoUtil.isTestCaseValidForTheExecution(testCaseDTO);

		if (HealthChecker.signalTerminateExecution) {
			throw new SkipException(
					GlobalConstants.TARGET_ENV_HEALTH_CHECK_FAILED + HealthChecker.healthCheckFailureMapS
			);
		}

		String inputJson = getJsonFromTemplate(testCaseDTO.getInput(), testCaseDTO.getInputTemplate());
		inputJson = MimotoUtil.inputstringKeyWordHandeler(inputJson, testCaseName);

		if (testCaseName.equals("Mimoto_UnlockWalletForTemporarilyLock_TemporaryLocker_IncorrectWalletPin_Neg")) {
			for (int i = 0; i < MimotoConfigManager.getMaxFailedAttemptsAllowedPerCycle(); i++) {
				response = postWithPathParamsBodyAndCookie(
						ApplnURI + testCaseDTO.getEndPoint(),
						inputJson,
						COOKIENAME,
						testCaseDTO.getRole(),
						testCaseDTO.getTestCaseName(),
						pathParams
				);
			}
		} else if (testCaseName.equals("Mimoto_UnlockWallet_LastAttemptBeforeLockout_Neg")) {
			// The last_attempt_before_lockout warning only appears on the second-to-last failed
			// attempt of the FINAL lock cycle (see WalletLockService.isLastSecondAttemptBeforePermanentLock,
			// which requires currentCycleCount == maxLockCyclesAllowed). To reach the final cycle we must
			// first burn through (maxLockCyclesAllowed - 1) complete cycles of wrong-PIN attempts, each
			// followed by waiting out that cycle's real temporary lock period (wallet.passcode.retryBlockedUntil
			// minutes), since WalletUnlockService rejects further attempts with "temporarily_locked" until the
			// lock actually expires — no amount of rapid-fire calls can skip this.
			int maxAttemptsPerCycle = MimotoConfigManager.getMaxFailedAttemptsAllowedPerCycle();
			int maxLockCycles = MimotoConfigManager.getMaxLockCyclesAllowed();
			long waitMillis = (MimotoConfigManager.getRetryBlockedUntilMinutes() * 60 * 1000L) + 5000L;

			for (int cycle = 0; cycle < maxLockCycles - 1; cycle++) {
				for (int attempt = 0; attempt < maxAttemptsPerCycle; attempt++) {
					postWithPathParamsBodyAndCookie(
							ApplnURI + testCaseDTO.getEndPoint(),
							inputJson,
							COOKIENAME,
							testCaseDTO.getRole(),
							testCaseDTO.getTestCaseName(),
							pathParams
					);
				}
				try {
					logger.info("Waiting " + waitMillis + " ms for temporary wallet lock (cycle " + (cycle + 1)
							+ " of " + (maxLockCycles - 1) + ") to expire before continuing lockout drive");
					Thread.sleep(waitMillis);
				} catch (InterruptedException e) {
					logger.error(e.getMessage());
					Thread.currentThread().interrupt();
				}
			}

			// Now in the final cycle: consume (N - 2) wrong attempts so that this test's own
			// real call below becomes exactly the (N - 1)th attempt of the final cycle.
			for (int attempt = 0; attempt < maxAttemptsPerCycle - 2; attempt++) {
				postWithPathParamsBodyAndCookie(
						ApplnURI + testCaseDTO.getEndPoint(),
						inputJson,
						COOKIENAME,
						testCaseDTO.getRole(),
						testCaseDTO.getTestCaseName(),
						pathParams
				);
			}

			// The real (N - 1)th attempt of the final cycle — expected to return last_attempt_before_lockout.
			response = postWithPathParamsBodyAndCookie(
					ApplnURI + testCaseDTO.getEndPoint(),
					inputJson,
					COOKIENAME,
					testCaseDTO.getRole(),
					testCaseDTO.getTestCaseName(),
					pathParams
			);
		} else {
			response = postWithPathParamsBodyAndCookie(
					ApplnURI + testCaseDTO.getEndPoint(),
					inputJson,
					COOKIENAME,
					testCaseDTO.getRole(),
					testCaseDTO.getTestCaseName(),
					pathParams
			);
		}

		Map<String, List<OutputValidationDto>> ouputValid = OutputValidationUtil.doJsonOutputValidation(
				response.asString(),
				getJsonFromTemplate(testCaseDTO.getOutput(), testCaseDTO.getOutputTemplate()),
				testCaseDTO,
				response.getStatusCode()
		);

		Reporter.log(ReportUtil.getOutputValidationReport(ouputValid));

		if (!OutputValidationUtil.publishOutputResult(ouputValid)) {
			throw new AdminTestException("Failed at output validation");
		}
	}



	/**
	 * The method ser current test name to result
	 *
	 * @param result
	 */
	@AfterMethod(alwaysRun = true)
	public void setResultTestName(ITestResult result) {
		result.setAttribute("TestCaseName", testCaseName);
	}

}